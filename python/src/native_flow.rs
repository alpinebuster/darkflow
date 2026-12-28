//! Native flow-level binding. The CLI's FlowTable is the only partitioner;
//! the wrapper adds cache metadata without changing flow/sequence semantics.
use std::{cell::Cell, net::IpAddr, sync::Mutex};

use anyhow::{anyhow, ensure, Context, Result};
use common::ip_protocol;
use pyo3::{exceptions::{PyRuntimeError, PyValueError}, prelude::*, types::PyBytes};
use tokio::{runtime::{Builder, Runtime}, sync::mpsc::{self, UnboundedReceiver}};

use crate::{
    capture_reader::{CaptureReader, CapturedPacket},
    flow_table::FlowTable,
    flows::{dark_flow::Darkflow, row::Record, util::FlowExpireCause},
    packet_decoder::decode_frame_with_metadata,
    packet_features::PacketFeatures,
    Flow, MAX_BATCH,
};

// Only the synchronous, single-reader offline task uses this metadata. Each
// packet is submitted individually (no run/batch combining inside FlowTable),
// with the context scoped to the very same update call. No task is spawned.
#[derive(Clone, Copy)]
struct PacketContext { ordinal: u64, header: u8, limit: usize }
thread_local! { static PACKET_CONTEXT: Cell<Option<PacketContext>> = const { Cell::new(None) }; }

#[derive(Clone)]
struct NativeFlow {
    flow: Darkflow,
    id: u64,
    full_n: u64,
    headers: Vec<u8>,
    ordinals: Vec<u64>,
}

impl Flow for NativeFlow {
    fn new(key: impl Into<Option<String>>, src: IpAddr, sport: u16, dst: IpAddr,
        dport: u16, protocol: u8, timestamp: i64) -> Self {
        Self { flow: Darkflow::new(key, src, sport, dst, dport, protocol, timestamp),
            id: 0, full_n: 0, headers: Vec::new(), ordinals: Vec::new() }
    }
    fn update_flow(&mut self, packet: &PacketFeatures, fwd: bool) -> bool {
        let ctx = PACKET_CONTEXT.with(|c| c.get().expect("missing offline packet context"));
        if self.full_n == 0 { self.id = ctx.ordinal; }
        self.full_n += 1;
        let retain = self.headers.len() < ctx.limit;
        if retain { self.headers.push(ctx.header); }
        // Native-byte baselines need the first five frames even for short caches.
        if self.ordinals.len() < ctx.limit.max(5) { self.ordinals.push(ctx.ordinal); }
        self.flow.update_prefix(packet, fwd, retain)
    }
    fn close_flow(&mut self, timestamp: i64, cause: FlowExpireCause) { self.flow.close_flow(timestamp, cause); }
    fn write_fields(&self, out: &mut impl Record) { self.flow.write_fields(out); }
    fn write_clean_fields(&self, out: &mut impl Record) { self.flow.write_clean_fields(out); }
    fn get_first_timestamp_us(&self) -> i64 { self.flow.get_first_timestamp_us() }
    fn get_features() -> String { Darkflow::get_features() }
    fn get_features_without_contamination() -> String { Darkflow::get_features_without_contamination() }
    fn is_expired(&self, timestamp: i64, active: u64, idle: u64) -> (bool, FlowExpireCause) {
        self.flow.is_expired(timestamp, active, idle)
    }
}

fn timestamp_ns(packet: &CapturedPacket<'_>) -> Result<i64> {
    i64::try_from(packet.timestamp_ns).context("capture timestamp outside signed nanosecond range")
}

fn decode_native(
    packet: &CapturedPacket<'_>,
    include_udp: bool,
) -> Result<Option<(PacketFeatures, u8)>> {
    let Some((features, header)) =
        decode_frame_with_metadata(packet.data, packet.timestamp_us, false)
    else {
        return Ok(None);
    };
    // By default, admit the same TCP/UDP/ICMP protocol set as the CLI.
    // include_udp=false narrows this to TCP only; flow direction, keying,
    // timeout and teardown remain owned by the shared FlowTable/BasicFlow.
    if features.protocol != ip_protocol::TCP
        && !(include_udp
            && matches!(
                features.protocol,
                ip_protocol::UDP | ip_protocol::ICMP | ip_protocol::ICMPV6
            ))
    {
        return Ok(None);
    }
    Ok(Some((features, header)))
}

// Capture stats are based on all records (including rejected packets), at
// nanosecond precision. Flow features/durations use native CLI microseconds.
type Stats = (u64, u64, Option<i64>, Option<i64>, u64, u64);
#[derive(Default)]
struct CaptureStats {
    count: u64,
    accepted: u64,
    tcp: u64,
    udp: u64,
    icmp: u64,
    icmpv6: u64,
    first: Option<i64>,
    last: Option<i64>,
    previous: Option<i64>,
    regressions: u64,
    max_backward: u64,
}
impl CaptureStats {
    fn observe_protocol(&mut self, protocol: u8) {
        match protocol {
            ip_protocol::TCP => self.tcp += 1,
            ip_protocol::UDP => self.udp += 1,
            ip_protocol::ICMP => self.icmp += 1,
            ip_protocol::ICMPV6 => self.icmpv6 += 1,
            _ => {}
        }
    }

    fn protocol_counts(&self) -> (u64, u64, u64, u64) {
        (self.tcp, self.udp, self.icmp, self.icmpv6)
    }

    fn observe(&mut self, ns: i64) -> u64 {
        let ordinal = self.count;
        self.count += 1;
        self.first = Some(self.first.map_or(ns, |t| t.min(ns)));
        self.last = Some(self.last.map_or(ns, |t| t.max(ns)));
        if let Some(prev) = self.previous {
            if ns < prev { self.regressions += 1; self.max_backward = self.max_backward.max(prev.abs_diff(ns)); }
        }
        self.previous = Some(ns);
        ordinal
    }
    fn snapshot(&self) -> Stats { (self.count, self.accepted, self.first, self.last, self.regressions, self.max_backward) }
}

struct FlowState {
    reader: CaptureReader,
    table: FlowTable<NativeFlow>,
    receiver: UnboundedReceiver<NativeFlow>,
    stats: CaptureStats,
    include_udp: bool,
    packet_limit: usize,
    interval_us: i64,
    next_check: Option<i64>,
    last_timestamp: Option<i64>,
    eof: bool,
    failed: bool,
    /// Capture read/decoding error, exposed after the valid prefix is drained.
    read_error: Option<String>,
}

impl FlowState {
    async fn finish_capture(&mut self) {
        if let Some(timestamp_us) = self.last_timestamp {
            // Match the offline CLI: expire, then export every remaining flow
            // from the valid prefix before surfacing a capture read error.
            self.table.export_expired_flows(timestamp_us).await;
            self.table.export_all_flows(timestamp_us).await;
        }
        self.eof = true;
    }

    async fn step(&mut self, limit: usize) -> Result<(Vec<NativeFlow>, Stats, bool)> {
        ensure!(!self.failed, "flow reader failed; reopen capture");
        // Bound work between Python progress updates, even if no flow expires.
        let mut budget = MAX_BATCH;
        while !self.eof && self.receiver.len() < limit && budget > 0 {
            let mut capture_error = None;
            let mut reached_eof = false;

            match self.reader.next_window() {
                Ok(Some(window)) => {
                    for captured in window.take(budget) {
                        let captured = match captured {
                            Ok(packet) => packet,
                            Err(error) => {
                                capture_error = Some(format!("{error:#}"));
                                break;
                            }
                        };
                        budget -= 1;

                        let ordinal = match timestamp_ns(&captured) {
                            Ok(timestamp_ns) => self.stats.observe(timestamp_ns),
                            Err(error) => {
                                capture_error = Some(format!("{error:#}"));
                                break;
                            }
                        };
                        let ts = captured.timestamp_us;
                        self.last_timestamp = Some(ts);

                        // Sweep on the capture clock, including nontransport packets,
                        // before decoding, just like CLI pcap::dispatch_packets.
                        if self.next_check.is_none_or(|next| ts >= next) {
                            self.table.export_expired_flows(ts).await;
                            self.next_check = Some(ts.saturating_add(self.interval_us));
                        }

                        let decoded = match decode_native(&captured, self.include_udp) {
                            Ok(decoded) => decoded,
                            Err(error) => {
                                capture_error = Some(format!("{error:#}"));
                                break;
                            }
                        };
                        if let Some((features, header)) = decoded {
                            self.stats.accepted += 1;
                            self.stats.observe_protocol(features.protocol);
                            PACKET_CONTEXT.with(|c| c.set(Some(PacketContext {
                                ordinal,
                                header,
                                limit: self.packet_limit,
                            })));
                            self.table
                                .process_packet_without_expiration_scan(&features)
                                .await;
                            PACKET_CONTEXT.with(|c| c.set(None));
                        }
                        if self.receiver.len() >= limit {
                            break;
                        }
                    }
                }
                Ok(None) => reached_eof = true,
                Err(error) => capture_error = Some(format!("{error:#}")),
            }

            // Drop the borrowed capture window before mutably finalizing the
            // rest of FlowState. This also preserves all flows from a valid
            // prefix when the final PCAP record is truncated/corrupt.
            if reached_eof || capture_error.is_some() {
                self.read_error = capture_error;
                self.finish_capture().await;
                break;
            }
        }
        let mut flows = Vec::with_capacity(limit.min(self.receiver.len()));
        while flows.len() < limit {
            match self.receiver.try_recv() { Ok(flow) => flows.push(flow), Err(_) => break }
        }
        Ok((flows, self.stats.snapshot(), self.eof && self.receiver.is_empty()))
    }
}

// id, protocol, oriented endpoints, full count, first/last us, expiration
// cause, feature matrix, TCP header bytes, little-endian u64 record ordinals.
type Endpoints = (String, u16, String, u16);
type PyFlow = (
    u64,
    u8,
    Endpoints,
    u64,
    i64,
    i64,
    String,
    Py<PyBytes>,
    Py<PyBytes>,
    Py<PyBytes>,
);

#[pyclass(module = "darkflow_native")]
pub(crate) struct FlowReader { state: Mutex<FlowState>, runtime: Runtime }

fn py_error(error: anyhow::Error) -> PyErr { PyRuntimeError::new_err(format!("{error:#}")) }

#[pymethods]
impl FlowReader {
    #[new]
    // Defaults mirror the RustiFlow/DarkFlow CLI. Dataset-specific pipelines
    // pass their own timeout and protocol policy explicitly.
    #[pyo3(signature = (path, active_timeout=3600, idle_timeout=120, expiration_check_interval=60, include_udp=true, packet_limit=None))]
    fn new(path: &str, active_timeout: u64, idle_timeout: u64, expiration_check_interval: u64,
        include_udp: bool, packet_limit: Option<usize>) -> PyResult<Self> {
        if packet_limit == Some(0) || expiration_check_interval == 0 || expiration_check_interval > i64::MAX as u64 / 1_000_000 {
            return Err(PyValueError::new_err("positive packet_limit and representable positive expiration_check_interval required"));
        }
        // Use the same capture/timestamp policy as the CLI. Read errors are
        // retained on FlowReader after all flows from the valid prefix drain.
        let reader = CaptureReader::open(path).map_err(py_error)?.0;
        let (sender, receiver) = mpsc::unbounded_channel();
        let table = FlowTable::new(active_timeout, idle_timeout, None, sender, expiration_check_interval);
        let runtime = Builder::new_current_thread().build().map_err(|e| py_error(e.into()))?;
        Ok(Self { runtime, state: Mutex::new(FlowState { reader, table, receiver,
            stats: CaptureStats::default(), include_udp, packet_limit: packet_limit.unwrap_or(usize::MAX),
            interval_us: (expiration_check_interval * 1_000_000) as i64, next_check: None,
            last_timestamp: None, eof: false, failed: false, read_error: None }) })
    }

    /// Byte offset of a parser-classified incomplete final record, if encountered.
    /// Query after done=true; `read_error` contains the corresponding error.
    #[getter]
    fn truncated_tail_offset(&self) -> PyResult<Option<usize>> {
        let state = self.state.lock()
            .map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.reader.truncated_tail_offset())
    }

    /// Capture read error, if any. Valid-prefix flows are returned before this
    /// becomes relevant; inspect it after `done` is true.
    #[getter]
    fn read_error(&self) -> PyResult<Option<String>> {
        let state = self.state.lock()
            .map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.read_error.clone())
    }

    /// Accepted packet counts in (TCP, UDP, ICMPv4, ICMPv6) order.
    #[getter]
    fn protocol_packet_counts(&self) -> PyResult<(u64, u64, u64, u64)> {
        let state = self.state.lock()
            .map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.stats.protocol_counts())
    }

    /// (active FlowTable entries, completed flows waiting for Python).
    #[getter]
    fn pending_flow_counts(&self) -> PyResult<(usize, usize)> {
        let state = self.state.lock()
            .map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok((state.table.len(), state.receiver.len()))
    }

    /// Return (flows, cumulative capture statistics, done). An empty batch is
    /// not EOF unless done=true. `read_error` distinguishes a read failure
    /// after the valid prefix has been drained from a clean EOF.
    /// Each flow has a stable first-record ordinal ID.
    #[pyo3(signature = (limit=1024))]
    fn read_batch(&self, py: Python<'_>, limit: usize) -> PyResult<(Vec<PyFlow>, Stats, bool)> {
        if !(1..=MAX_BATCH).contains(&limit) { return Err(PyValueError::new_err("limit must be in 1..=8192")); }
        // Serialize numeric columns with the GIL released, then create only
        // three Python bytes objects per flow (no per-packet Python conversion).
        let (flows, stats, done) = py.detach(|| {
            let mut state = self.state.lock().map_err(|_| anyhow!("flow reader lock poisoned"))?;
            let (flows, stats, done) = match self.runtime.block_on(state.step(limit)) {
                Ok(batch) => batch,
                Err(err) => { state.failed = true; return Err(err); }
            };
            let flows: Vec<_> = flows.into_iter().map(|f| {
                let bytes = f.flow.packet_seq.f64_le_bytes();
                let ordinals: Vec<u8> = f.ordinals.iter().flat_map(|v| v.to_le_bytes()).collect();
                let basic = &f.flow.basic_flow;
                let endpoints = (
                    basic.ip_source.to_string(),
                    basic.port_source,
                    basic.ip_destination.to_string(),
                    basic.port_destination,
                );
                (
                    f.id,
                    basic.protocol,
                    endpoints,
                    f.full_n,
                    basic.first_timestamp_us,
                    basic.last_timestamp_us,
                    basic.flow_expire_cause.as_str().to_owned(),
                    bytes,
                    f.headers,
                    ordinals,
                )
            }).collect();
            Ok((flows, stats, done))
        }).map_err(py_error)?;
        Ok((
            flows
                .into_iter()
                .map(
                    |(id, protocol, endpoints, n, first, last, cause, data, headers, ordinals)| {
                        (
                            id,
                            protocol,
                            endpoints,
                            n,
                            first,
                            last,
                            cause,
                            PyBytes::new(py, &data).unbind(),
                            PyBytes::new(py, &headers).unbind(),
                            PyBytes::new(py, &ordinals).unbind(),
                        )
                    },
                )
                .collect(),
            stats,
            done,
        ))
    }
}

// Replay exact frames by persisted capture ordinal, without a second flow
// partitioner or reconstructing packets that don't belong to the selection.
struct FrameState { reader: CaptureReader, next: u64, failed: bool }
type Frame = (u64, i64, i32, u32, Vec<u8>);
type PyFrame = (u64, i64, i32, u32, Py<PyBytes>);
#[pyclass(module = "darkflow_native")]
pub(crate) struct FrameReader { state: Mutex<FrameState> }
impl FrameState {
    fn read_selected(&mut self, indices: &[u64]) -> Result<Vec<Frame>> {
        ensure!(!self.failed, "frame reader failed; reopen capture");
        ensure!(indices.windows(2).all(|w| w[0] < w[1]) && indices.first().is_none_or(|&i| i >= self.next),
            "frame ordinals must be strictly increasing across calls");
        let mut frames = Vec::with_capacity(indices.len());
        while frames.len() < indices.len() {
            let window = self.reader.next_window()?.context("requested frame ordinal past EOF")?;
            for packet in window {
                let packet = packet?;
                let ordinal = self.next;
                self.next += 1;
                if ordinal == indices[frames.len()] {
                    frames.push((ordinal, timestamp_ns(&packet)?, packet.linktype, packet.wirelen, packet.data.to_vec()));
                    if frames.len() == indices.len() { break; }
                }
            }
        }
        Ok(frames)
    }
}
#[pymethods]
impl FrameReader {
    #[new]
    fn new(path: &str) -> PyResult<Self> {
        Ok(Self { state: Mutex::new(FrameState { reader: CaptureReader::open(path).map_err(py_error)?.0, next: 0, failed: false }) })
    }
    fn read_selected(&self, py: Python<'_>, indices: Vec<u64>) -> PyResult<Vec<PyFrame>> {
        if indices.len() > MAX_BATCH { return Err(PyValueError::new_err("at most 8192 ordinals per call")); }
        let frames = py.detach(|| {
            let mut state = self.state.lock().map_err(|_| anyhow!("frame reader lock poisoned"))?;
            match state.read_selected(&indices) { Ok(frames) => Ok(frames), Err(err) => { state.failed = true; Err(err) } }
        }).map_err(py_error)?;
        Ok(frames.into_iter().map(|(id, ts, link, wire, data)| (id, ts, link, wire, PyBytes::new(py, &data).unbind())).collect())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn fixture_path(name: &str) -> String {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../darkflow/tests/data")
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    fn extract_all(path: &str, include_udp: bool) -> (usize, Option<String>) {
        let reader = CaptureReader::open(path)
            .expect("fixture should open")
            .0;
        let (sender, receiver) = mpsc::unbounded_channel();
        let table = FlowTable::new(3600, 120, None, sender, 60);
        let mut state = FlowState {
            reader,
            table,
            receiver,
            stats: CaptureStats::default(),
            include_udp,
            packet_limit: usize::MAX,
            interval_us: 60_000_000,
            next_check: None,
            last_timestamp: None,
            eof: false,
            failed: false,
            read_error: None,
        };
        let runtime = Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");

        let mut flow_count = 0;
        loop {
            let (flows, _, done) = runtime
                .block_on(state.step(1024))
                .expect("FlowReader should return all readable flows");
            flow_count += flows.len();
            if done {
                break;
            }
        }
        (flow_count, state.read_error)
    }

    #[test]
    fn flow_reader_returns_all_flows_from_normal_and_truncated_capture_prefixes() {
        let normal = extract_all(&fixture_path("nmap_tcp_syn_version.pcap"), true);
        assert_eq!(normal.0, 17);
        assert!(normal.1.is_none(), "unexpected read error: {:?}", normal.1);

        let truncated = extract_all(&fixture_path("nmap_tcp_syn_version_truncated.pcap"), true);
        assert_eq!(truncated.0, 17);
        assert!(
            truncated
                .1
                .as_deref()
                .is_some_and(|error| error.contains("incomplete record at offset 3653")),
            "expected the truncated-tail error, got {:?}",
            truncated.1
        );

        let mixed_protocols = extract_all(&fixture_path("nmap_udp_version.pcap"), true);
        assert_eq!(mixed_protocols.0, 56);
        assert!(mixed_protocols.1.is_none());

        let tcp_only = extract_all(&fixture_path("nmap_udp_version.pcap"), false);
        assert_eq!(tcp_only.0, 2);
        assert!(tcp_only.1.is_none());
    }
}
