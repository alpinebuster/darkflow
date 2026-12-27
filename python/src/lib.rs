//! Offline-only Python bridge. Share the CLI's actual wire decoder and
//! sequence field implementation; do not build the eBPF or CLI crates.
#![allow(dead_code)] // Some shared CLI APIs are unused by this extension.

#[path = "../../darkflow/src/capture_reader.rs"]
mod capture_reader;
#[path = "../../darkflow/src/flow_key.rs"]
mod flow_key;
#[path = "../../darkflow/src/packet_features.rs"]
mod packet_features;
#[path = "../../darkflow/src/sequence_fields.rs"]
mod sequence_fields;

#[path = "../../darkflow/src/export_profile.rs"]
mod export_profile;
#[path = "../../darkflow/src/flow_table.rs"]
mod flow_table;
mod flows;
mod native_flow;
mod output;
use flows::flow::Flow;

use anyhow::{bail, Context};
use capture_reader::{CaptureReader, CapturedPacket};
use common::ip_protocol;
use packet_features::PacketFeatures;
use pyo3::{exceptions::{PyRuntimeError, PyValueError}, prelude::*, types::PyBytes};
use sequence_fields::{sequence_row, FEATURE_NAMES};
use std::sync::Mutex;

const API_VERSION: u32 = 2;
const FLOW_API_VERSION: u32 = 3;
const MAX_BATCH: usize = 8192;
const MAX_NATIVE_BYTES: usize = 8 * 1024 * 1024;

/// The capture's linktype, not an Ethernet-vs-cooked heuristic, selects L3.
/// Reject unsupported linktypes so an empty/partial cache is never silently
/// published for an undecodable capture format.
fn network_packet(data: &[u8], linktype: i32) -> anyhow::Result<Option<(&[u8], bool)>> {
    let (mut kind, mut payload) = match linktype {
        1 if data.len() >= 14 => (u16::from_be_bytes([data[12], data[13]]), &data[14..]),
        113 if data.len() >= 16 => (u16::from_be_bytes([data[14], data[15]]), &data[16..]),
        276 if data.len() >= 20 => (u16::from_be_bytes([data[0], data[1]]), &data[20..]),
        // DLT_NULL / LOOP: the IP version nibble identifies the IP payload,
        // without assuming the originating system's address-family numbering.
        0 | 108 if data.len() >= 4 => return Ok(ip_version(&data[4..])),
        12 | 101 | 228 | 229 => return Ok(ip_version(data)),
        0 | 1 | 108 | 113 | 276 => return Ok(None),
        _ => bail!("unsupported PCAP linktype {linktype}"),
    };
    let mut vlan = false;
    while matches!(kind, 0x8100 | 0x88a8 | 0x9100) {
        if payload.len() < 4 {
            return Ok(None);
        }
        vlan = true;
        kind = u16::from_be_bytes([payload[2], payload[3]]);
        payload = &payload[4..];
    }
    let expected = match kind {
        0x0800 => 4,
        0x86dd => 6,
        _ => return Ok(None),
    };
    Ok(payload.first().filter(|b| **b >> 4 == expected).map(|_| (payload, vlan)))
}

fn ip_version(data: &[u8]) -> Option<(&[u8], bool)> {
    match data.first()? >> 4 {
        4 | 6 => Some((data, false)),
        _ => None,
    }
}

// (version, protocol, src, dst, sport, dport, flags, ISN, TCP+IP header bytes,
//  sequence row with direction=+1 and elapsed=0 placeholders).
type Decoded = (u8, u8, String, String, u16, u16, u8, u32, u8, Vec<i64>);
type Native = (i32, u32, Vec<u8>);
type Record = (i64, Option<Decoded>, Option<Native>);
type PyRecord = (i64, Option<Decoded>, Option<(i32, u32, Py<PyBytes>)>);

fn decode(captured: CapturedPacket<'_>, cic: bool, include_udp: bool, with_native: bool)
    -> anyhow::Result<Record>
{
    let time_ns = i64::try_from(captured.timestamp_ns)
        .context("capture timestamp outside signed nanosecond range")?;
    let Some((ip, vlan)) = network_packet(captured.data, captured.linktype)? else {
        return Ok((time_ns, None, None));
    };
    let version = ip[0] >> 4;
    if cic && (version != 4 || vlan) {
        return Ok((time_ns, None, None));
    }
    // Validate IP header size before calling the shared wire decoder.
    let ipv4_header = if version == 4 {
        let length = usize::from(ip[0] & 15) * 4;
        if length < 20 || ip.len() < length {
            return Ok((time_ns, None, None));
        }
        length
    } else {
        if ip.len() < 40 {
            return Ok((time_ns, None, None));
        }
        0
    };
    let features = if version == 4 {
        PacketFeatures::from_ipv4_packet(ip, captured.timestamp_us, false)
    } else {
        PacketFeatures::from_ipv6_packet(ip, captured.timestamp_us, false)
    };
    let Some(packet) = features else {
        return Ok((time_ns, None, None));
    };
    if packet.protocol != ip_protocol::TCP
        && !(include_udp && packet.protocol == ip_protocol::UDP)
        && packet.protocol != ip_protocol::ICMP
        && packet.protocol != ip_protocol::ICMPV6
    {
        return Ok((time_ns, None, None));
    }
    // CIC permits decoded IPv4 first fragments. Legacy excludes all fragments.
    if !cic && ((version == 4 && packet.ip_flags & 1 != 0)
        || (version == 6 && packet.ip_flags & 2 == 0))
    {
        return Ok((time_ns, None, None));
    }
    // For TCP merging, only expose an exact header length on complete,
    // unfragmented IPv4 packets. IPv6 remains nonmergeable (as before).
    let tcp_header_bytes = if version == 4 && packet.protocol == ip_protocol::TCP
        && packet.ip_flags & 1 == 0 && (20..=60).contains(&packet.header_length)
        && ipv4_header + usize::from(packet.header_length) <= usize::from(packet.length)
        && usize::from(packet.length) <= ip.len()
    {
        (ipv4_header + usize::from(packet.header_length)) as u8
    } else {
        0
    };
    let row = sequence_row(&packet, true, 0).to_vec();
    let decoded = (version, packet.protocol, packet.source_ip.to_string(),
        packet.destination_ip.to_string(), packet.source_port, packet.destination_port,
        packet.flags, packet.sequence_number, tcp_header_bytes, row);
    let native = with_native.then(|| (captured.linktype, captured.wirelen, captured.data.to_vec()));
    Ok((time_ns, Some(decoded), native))
}

#[pyclass(module = "darkflow_native")]
struct PcapReader {
    state: Mutex<ReaderState>,
}

struct ReaderState {
    reader: CaptureReader,
    cic: bool,
    include_udp: bool,
    with_native: bool,
    done: bool,
}

impl ReaderState {
    fn read_records(&mut self, limit: usize) -> anyhow::Result<Vec<Record>> {
        let mut output = Vec::with_capacity(limit);
        let mut native_bytes = 0;
        while output.len() < limit && !self.done && native_bytes < MAX_NATIVE_BYTES {
            let Some(window) = self.reader.next_window()? else {
                self.done = true;
                break;
            };
            // Dropping a partly consumed window is safe: CaptureReader tracks
            // only the bytes of yielded frames and resumes at the next record.
            for captured in window.take(limit - output.len()) {
                let record = decode(captured?, self.cic, self.include_udp, self.with_native)?;
                native_bytes += record.2.as_ref().map_or(0, |(_, _, data)| data.len());
                output.push(record);
                if native_bytes >= MAX_NATIVE_BYTES {
                    break;
                }
            }
        }
        Ok(output)
    }
}

#[pymethods]
impl PcapReader {
    #[new]
    #[pyo3(signature = (path, include_udp=true, flow_mode="cicflowmeter", with_native=false))]
    fn new(path: &str, include_udp: bool, flow_mode: &str, with_native: bool) -> PyResult<Self> {
        let cic = match flow_mode {
            "cicflowmeter" => true,
            "legacy" => false,
            _ => return Err(PyValueError::new_err("unsupported flow_mode")),
        };
        let reader = CaptureReader::open_with_policy(path, true)
            .map_err(|e| PyRuntimeError::new_err(format!("{e:#}")))?;
        Ok(Self { state: Mutex::new(ReaderState { reader, cic, include_udp, with_native, done: false }) })
    }

    /// Bounded batches in original capture order. Include rejected packet
    /// timestamps for capture statistics, but never copy their frames.
    /// The GIL is released during file reading and Rust decoding.
    #[pyo3(signature = (limit=4096))]
    fn read_batch(&self, py: Python<'_>, limit: usize) -> PyResult<Vec<PyRecord>> {
        if !(1..=MAX_BATCH).contains(&limit) {
            return Err(PyValueError::new_err("limit must be in 1..=8192"));
        }
        let records = py.detach(|| {
            let mut state = self.state.lock()
                .map_err(|_| anyhow::anyhow!("capture reader lock poisoned"))?;
            match state.read_records(limit) {
                Ok(records) => Ok(records),
                Err(error) => {
                    state.done = true;
                    Err(error)
                }
            }
        }).map_err(|e| PyRuntimeError::new_err(format!("{e:#}")))?;
        Ok(records.into_iter().map(|(time, decoded, native)| {
            let native = native.map(|(linktype, wirelen, data)| {
                (linktype, wirelen, PyBytes::new(py, &data).unbind())
            });
            (time, decoded, native)
        }).collect())
    }
}

#[pymodule]
fn darkflow_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("API_VERSION", API_VERSION)?;
    m.add("FEATURE_NAMES", FEATURE_NAMES.to_vec())?;
    m.add_class::<PcapReader>()?;
    m.add("FLOW_API_VERSION", FLOW_API_VERSION)?;
    m.add_class::<native_flow::FlowReader>()?;
    m.add_class::<native_flow::FrameReader>()?;
    Ok(())
}
