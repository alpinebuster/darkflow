//! Native flow-level binding. The CLI's FlowTable is the only partitioner;
//! the wrapper adds cache metadata without changing flow/sequence semantics.
use std::{cell::Cell, collections::{BTreeMap, HashMap, HashSet, VecDeque}, net::IpAddr, sync::Mutex};

use anyhow::{anyhow, ensure, Context, Result};
use common::ip_protocol;
use pyo3::{exceptions::{PyRuntimeError, PyValueError}, prelude::*, types::PyBytes};
use tokio::{runtime::{Builder, Runtime}, sync::mpsc::{self, UnboundedReceiver}};

use crate::{capture_reader::{CaptureReader, CapturedPacket}, flow_table::FlowTable,
    flow_key::{FlowKey, KeyOrientation},
    flows::{dark_flow::{Darkflow, TcpHandshake}, row::Record, util::FlowExpireCause},
    network_packet, packet_features::PacketFeatures, Flow, MAX_BATCH};

// Only the synchronous, single-reader offline task uses this metadata. Each
// packet is submitted individually (no run/batch combining inside FlowTable),
// with the context scoped to the very same update call. No task is spawned.
#[derive(Clone, Copy)]
struct PacketContext { ordinal: u64, header: u8, limit: usize }
thread_local! {
    static PACKET_CONTEXT: Cell<Option<PacketContext>> = const { Cell::new(None) };
    static ASSIGNED_FLOW_ID: Cell<Option<u64>> = const { Cell::new(None) };
}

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
        ASSIGNED_FLOW_ID.with(|c| c.set(Some(self.id)));
        self.full_n += 1;
        let retain = self.headers.len() < ctx.limit;
        if retain { self.headers.push(ctx.header); }
        // Native-byte baselines need the first five frames even for short caches.
        if self.ordinals.len() < ctx.limit.max(5) { self.ordinals.push(ctx.ordinal); }
        self.flow.update_prefix(packet, fwd, retain)
    }
    fn starts_new_instance(&self, packet: &PacketFeatures, fwd: bool) -> bool {
        self.flow.starts_new_instance(packet, fwd)
    }
    fn close_flow(&mut self, timestamp: i64, cause: FlowExpireCause) { self.flow.close_flow(timestamp, cause); }
    fn write_fields(&self, out: &mut impl Record) { self.flow.write_fields(out); }
    fn write_clean_fields(&self, out: &mut impl Record) { self.flow.write_clean_fields(out); }
    fn get_first_timestamp_us(&self) -> i64 { self.flow.get_first_timestamp_us() }
    fn get_features() -> String { Darkflow::get_features() }
    fn get_features_without_contamination() -> String { Darkflow::get_features_without_contamination() }
    fn is_expired(&self, timestamp: i64, active: u64, idle: u64) -> (bool, FlowExpireCause) {
        // CICFlowMeter activity gaps do not terminate TCP connections.
        // Keep collecting the original prefix through a gap, bounded by
        // active timeout and normal TCP termination. UDP still uses idle.
        let idle = if self.flow.basic_flow.protocol == ip_protocol::TCP { u64::MAX } else { idle };
        self.flow.is_expired(timestamp, active, idle)
    }
}

fn timestamp_ns(packet: &CapturedPacket<'_>) -> Result<i64> {
    i64::try_from(packet.timestamp_ns).context("capture timestamp outside signed nanosecond range")
}

fn decode_native(packet: &CapturedPacket<'_>, include_udp: bool) -> Result<Option<(PacketFeatures, u8)>> {
    let Some((ip, _)) = network_packet(packet.data, packet.linktype)? else { return Ok(None); };
    let version = ip[0] >> 4;
    let features = if version == 4 {
        PacketFeatures::from_ipv4_packet(ip, packet.timestamp_us, false)
    } else {
        PacketFeatures::from_ipv6_packet(ip, packet.timestamp_us, false)
    };
    let Some(features) = features else { return Ok(None); };
    if features.protocol != ip_protocol::TCP && !(include_udp && features.protocol == ip_protocol::UDP) {
        return Ok(None);
    }
    // Same conservative merge metadata as the packet-level binding. Not a
    // filter: native fragment acceptance and length semantics stay unchanged.
    let ip_header = usize::from(ip[0] & 15) * 4;
    let header = if version == 4 && features.protocol == ip_protocol::TCP
        && ip_header >= 20 && features.ip_flags & 1 == 0
        && (20..=60).contains(&features.header_length)
        && ip_header + usize::from(features.header_length) <= usize::from(features.length)
        && usize::from(features.length) <= ip.len()
    { (ip_header + usize::from(features.header_length)) as u8 } else { 0 };
    Ok(Some((features, header)))
}

// Read/decode a bounded prefix once, then process it and continue the same
// CaptureReader. Only the date histogram survives through EOF.
const DAY_NS: i64 = 86_400_000_000_000;
const OUTLIER_DAYS: i64 = 180;
const REFERENCE_PACKETS: usize = 4096;

#[derive(Default)]
struct TimestampHistogram {
    // UTC day -> (count, first ordinal, first ns)
    days: BTreeMap<i64, (u64, u64, i64)>,
    total: u64,
}
impl TimestampHistogram {
    fn observe(&mut self, ns: i64) {
        let entry = self.days.entry(ns.div_euclid(DAY_NS)).or_insert((0, self.total, ns));
        entry.0 += 1;
        self.total += 1;
    }
    fn reference(&self) -> Result<Option<(i64, i64)>> {
        if self.total == 0 { return Ok(None); }
        let mut cumulative = 0;
        let median = *self.days.iter().find(|(_, v)| {
            cumulative += v.0;
            cumulative > (self.total - 1) / 2
        }).expect("nonempty histogram").0;
        let mut trusted = 0u64;
        let mut first = None::<(u64, i64)>;
        for (&day, &(count, ordinal, ns)) in &self.days {
            if (day - median).abs() <= OUTLIER_DAYS {
                trusted += count;
                if first.is_none_or(|(old, _)| ordinal < old) { first = Some((ordinal, ns)); }
            }
        }
        ensure!(trusted > self.total / 2, "Ambiguous PCAP timestamp eras: no majority within the trusted window");
        Ok(Some((median, first.expect("trusted histogram").1.div_euclid(1000))))
    }
    fn validate(&self, initial: Option<(i64, i64)>) -> Result<()> {
        let final_reference = self.reference()?;
        if let (Some((initial_day, _)), Some((final_day, _))) = (initial, final_reference) {
            ensure!(self.days.keys().all(|day|
                ((*day - initial_day).abs() <= OUTLIER_DAYS) ==
                ((*day - final_day).abs() <= OUTLIER_DAYS)),
                "Unstable PCAP timestamp reference: prefix UTC day {initial_day}, full median UTC day {final_day}; classification changed; no cache published");
        } else {
            ensure!(initial == final_reference, "Unstable PCAP timestamp reference: empty/nonempty mismatch; no cache published");
        }
        Ok(())
    }
}

// Own only decoded scalar features, not borrowed capture buffers or frame bytes.
struct BufferedPacket { ns: i64, us: i64, decoded: Option<(PacketFeatures, u8)> }
impl BufferedPacket {
    fn decode(packet: &CapturedPacket<'_>, include_udp: bool) -> Result<Self> {
        Ok(Self { ns: timestamp_ns(packet)?, us: packet.timestamp_us,
            decoded: decode_native(packet, include_udp)? })
    }
}

fn read_timestamp_prefix(reader: &mut CaptureReader, include_udp: bool)
    -> Result<(VecDeque<BufferedPacket>, Option<(i64, i64)>, bool)> {
    let mut prefix = VecDeque::with_capacity(REFERENCE_PACKETS);
    let mut histogram = TimestampHistogram::default();
    let mut input_eof = false;
    while prefix.len() < REFERENCE_PACKETS {
        let Some(window) = reader.next_window()? else { input_eof = true; break; };
        for captured in window.take(REFERENCE_PACKETS - prefix.len()) {
            let packet = BufferedPacket::decode(&captured?, include_udp)?;
            histogram.observe(packet.ns);
            prefix.push_back(packet);
        }
    }
    Ok((prefix, histogram.reference()?, input_eof))
}

// Capture stats are based on all records (including rejected packets), at
// nanosecond precision. Flow features/durations use native CLI microseconds.
type Stats = (u64, u64, Option<i64>, Option<i64>, u64, u64);
#[derive(Default)]
struct CaptureStats { count: u64, accepted: u64, first: Option<i64>, last: Option<i64>,
    previous: Option<i64>, regressions: u64, max_backward: u64 }
impl CaptureStats {
    fn observe(&mut self, ns: i64, outlier: bool) -> u64 {
        let ordinal = self.count;
        self.count += 1;
        if !outlier {
            self.first = Some(self.first.map_or(ns, |t| t.min(ns)));
            self.last = Some(self.last.map_or(ns, |t| t.max(ns)));
        }
        if let Some(prev) = self.previous {
            if ns < prev { self.regressions += 1; self.max_backward = self.max_backward.max(prev.abs_diff(ns)); }
        }
        self.previous = Some(ns);
        ordinal
    }
    fn snapshot(&self) -> Stats { (self.count, self.accepted, self.first, self.last, self.regressions, self.max_backward) }
}

/// History survives export, but never survives a PCAP. TCP can reopen
/// only on distinguishable handshake evidence; UDP can reopen after idle.
#[derive(Default)]
struct ConnectionHistory {
    handshake: TcpHandshake,
    last_us: i64,
    instance_id: Option<u64>,
}

struct FlowProcessor {
    table: FlowTable<NativeFlow>,
    receiver: UnboundedReceiver<NativeFlow>,
    stats: CaptureStats,
    history: HashMap<FlowKey, ConnectionHistory>,
    discarded_continuations: u64,
    timestamp_reference: Option<(i64, i64)>,
    timestamp_histogram: TimestampHistogram,
    timestamp_outliers: u64,
    quarantined_ids: HashSet<u64>,
    idle_timeout: u64,
    include_udp: bool,
    packet_limit: usize,
    interval_us: i64,
    next_check: Option<i64>,
    last_timestamp: Option<i64>,
}

struct FlowState {
    reader: CaptureReader,
    prefix: VecDeque<BufferedPacket>,
    input_eof: bool,
    processor: FlowProcessor,
    eof: bool,
    failed: bool,
}

impl FlowProcessor {
    async fn process(&mut self, packet: BufferedPacket) -> Result<()> {
        let ns = packet.ns;
        self.timestamp_histogram.observe(ns);
        let outlier = self.timestamp_reference.is_some_and(|(day, _)|
            (ns.div_euclid(DAY_NS) - day).abs() > OUTLIER_DAYS);
        let ordinal = self.stats.observe(ns, outlier);
        if outlier { self.timestamp_outliers += 1; }
        // Membership only: the entire resulting instance is quarantined.
        // A bad original timestamp must never advance the sweep clock.
        let ts = if outlier {
            self.last_timestamp.unwrap_or_else(|| self.timestamp_reference.expect("outlier reference").1)
        } else { packet.us };
        let clock = self.last_timestamp.map_or(ts, |old| old.max(ts));
        self.last_timestamp = Some(clock);
        // Sweep on the capture clock, including nontransport packets,
        // before flow admission, just like CLI pcap::dispatch_packets.
        if self.next_check.is_none_or(|next| clock >= next) {
            self.table.export_expired_flows(clock).await;
            self.next_check = Some(clock.saturating_add(self.interval_us));
        }
        if let Some((mut features, header)) = packet.decoded {
            features.timestamp_us = ts;
            let (key, orientation) = features.flow_key_value().canonicalize();
            let fwd = orientation == KeyOrientation::Canonical;
            let tcp = features.protocol == ip_protocol::TCP;
            let allow_new = self.history.get(&key).is_none_or(|old| {
                if tcp {
                    old.handshake.starts_new(&features, fwd)
                } else {
                    (features.timestamp_us.saturating_sub(old.last_us).max(0) as u128)
                        > u128::from(self.idle_timeout) * 1_000_000
                }
            });
            PACKET_CONTEXT.with(|c| c.set(Some(PacketContext { ordinal, header, limit: self.packet_limit })));
            ASSIGNED_FLOW_ID.with(|c| c.set(None));
            let assigned = self.table.process_packet_with_admission(&features, allow_new).await;
            let assigned_id = ASSIGNED_FLOW_ID.with(|c| c.take());
            PACKET_CONTEXT.with(|c| c.set(None));
            let old = self.history.entry(key).or_insert_with(|| ConnectionHistory {
                last_us: features.timestamp_us, ..Default::default()
            });
            if assigned {
                self.stats.accepted += 1;
                old.instance_id = Some(assigned_id.context("missing assigned flow instance ID")?);
                if tcp && allow_new {
                    old.handshake = TcpHandshake::default();
                }
            } else {
                self.discarded_continuations += 1;
            }
            if tcp && (assigned || !allow_new) {
                old.handshake.observe(&features, fwd);
            }
            // A late bad tail can invalidate an already exported instance.
            if outlier {
                if let Some(id) = old.instance_id { self.quarantined_ids.insert(id); }
            }
            // Dropped UDP tail packets still keep that session alive.
            old.last_us = old.last_us.max(features.timestamp_us);
        }
        Ok(())
    }
}

impl FlowState {
    async fn step(&mut self, limit: usize) -> Result<(Vec<NativeFlow>, Stats, bool)> {
        ensure!(!self.failed, "flow reader failed; reopen capture");
        let processor = &mut self.processor;
        let mut budget = MAX_BATCH;
        // Consume the already decoded prefix in original record order.
        while budget > 0 && processor.receiver.len() < limit {
            let Some(packet) = self.prefix.pop_front() else { break; };
            processor.process(packet).await?;
            budget -= 1;
        }
        while !self.eof && processor.receiver.len() < limit && budget > 0 {
            if !self.input_eof {
                if let Some(window) = self.reader.next_window()? {
                    for captured in window.take(budget) {
                        let packet = BufferedPacket::decode(&captured?, processor.include_udp)?;
                        processor.process(packet).await?;
                        budget -= 1;
                        if processor.receiver.len() >= limit { break; }
                    }
                    continue;
                }
                self.input_eof = true;
            }
            // No provisional result can be published before this check succeeds.
            processor.timestamp_histogram.validate(processor.timestamp_reference)?;
            if let Some(ts) = processor.last_timestamp {
                processor.table.export_expired_flows(ts).await;
                processor.table.export_all_flows(ts).await;
            }
            self.eof = true;
        }
        let mut flows = Vec::with_capacity(limit.min(processor.receiver.len()));
        while flows.len() < limit {
            match processor.receiver.try_recv() { Ok(flow) => flows.push(flow), Err(_) => break }
        }
        Ok((flows, processor.stats.snapshot(), self.eof && processor.receiver.is_empty()))
    }
}

// id, protocol, full count, first/last us, expiration cause, feature matrix,
// TCP header bytes, little-endian u64 capture record ordinals.
type PyFlow = (u64, u8, u64, i64, i64, String, Py<PyBytes>, Py<PyBytes>, Py<PyBytes>);

#[pyclass(module = "darkflow_native")]
pub(crate) struct FlowReader { state: Mutex<FlowState>, runtime: Runtime }

fn py_error(error: anyhow::Error) -> PyErr { PyRuntimeError::new_err(format!("{error:#}")) }

#[pymethods]
impl FlowReader {
    #[new]
    #[pyo3(signature = (path, active_timeout=120, idle_timeout=5, expiration_check_interval=5, include_udp=true, packet_limit=None))]
    fn new(py: Python<'_>, path: &str, active_timeout: u64, idle_timeout: u64, expiration_check_interval: u64,
        include_udp: bool, packet_limit: Option<usize>) -> PyResult<Self> {
        if packet_limit == Some(0) || expiration_check_interval == 0 || expiration_check_interval > i64::MAX as u64 / 1_000_000 {
            return Err(PyValueError::new_err("positive packet_limit and representable positive expiration_check_interval required"));
        }
        let (reader, prefix, timestamp_reference, input_eof) = py.detach(|| {
            let mut reader = CaptureReader::open_with_policy(path, true)?.recover_truncated_tail();
            let (prefix, reference, eof) = read_timestamp_prefix(&mut reader, include_udp)?;
            Ok::<_, anyhow::Error>((reader, prefix, reference, eof))
        }).map_err(py_error)?;
        let (sender, receiver) = mpsc::unbounded_channel();
        let table = FlowTable::new(active_timeout, idle_timeout, None, sender, expiration_check_interval);
        let runtime = Builder::new_current_thread().build().map_err(|e| py_error(e.into()))?;
        Ok(Self { runtime, state: Mutex::new(FlowState { reader, prefix, input_eof, eof: false, failed: false,
            processor: FlowProcessor { table, receiver,
            stats: CaptureStats::default(), history: HashMap::new(), discarded_continuations: 0,
            timestamp_reference, timestamp_histogram: TimestampHistogram::default(), timestamp_outliers: 0, quarantined_ids: HashSet::new(),
            idle_timeout, include_udp, packet_limit: packet_limit.unwrap_or(usize::MAX),
            interval_us: (expiration_check_interval * 1_000_000) as i64, next_check: None,
            last_timestamp: None } }) })
    }

    /// Byte offset of the discarded incomplete final record, if encountered.
    /// Query after done=true. Other capture errors still raise RuntimeError.
    #[getter]
    fn truncated_tail_offset(&self) -> PyResult<Option<usize>> {
        let state = self.state.lock()
            .map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.reader.truncated_tail_offset())
    }

    /// Transport records deliberately excluded from a second sample after
    /// an already-seen connection was exported. Not parser rejections.
    #[getter]
    fn discarded_continuation_packet_count(&self) -> PyResult<u64> {
        let state = self.state.lock().map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.processor.discarded_continuations)
    }

    /// Number of capture records outside the trusted UTC-day window.
    #[getter]
    fn timestamp_outlier_packet_count(&self) -> PyResult<u64> {
        let state = self.state.lock().map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok(state.processor.timestamp_outliers)
    }

    /// Provisional batch results must be filtered by these IDs after done=true.
    /// An outlier may arrive after its original instance was exported.
    #[getter]
    fn timestamp_quarantined_flow_ids(&self) -> PyResult<Vec<u64>> {
        let state = self.state.lock().map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        let mut ids: Vec<_> = state.processor.quarantined_ids.iter().copied().collect();
        ids.sort_unstable();
        Ok(ids)
    }

    /// (Active table entries, finalized entries waiting for the next batch).
    /// The counts are capture-local, not cumulative, and never used to cut flows.
    #[getter]
    fn pending_flow_counts(&self) -> PyResult<(usize, usize)> {
        let state = self.state.lock().map_err(|_| PyRuntimeError::new_err("flow reader lock poisoned"))?;
        Ok((state.processor.table.active_flow_count(), state.processor.receiver.len()))
    }

    /// Return (flows, cumulative capture statistics, done). An empty batch is
    /// not EOF unless done=true. Each flow has a stable first-record ordinal ID.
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
                (f.id, f.flow.basic_flow.protocol, f.full_n, f.flow.basic_flow.first_timestamp_us,
                    f.flow.basic_flow.last_timestamp_us, f.flow.basic_flow.flow_expire_cause.as_str().to_owned(),
                    bytes, f.headers, ordinals)
            }).collect();
            Ok((flows, stats, done))
        }).map_err(py_error)?;
        Ok((flows.into_iter().map(|(id, protocol, n, first, last, cause, data, headers, ordinals)|
            (id, protocol, n, first, last, cause, PyBytes::new(py, &data).unbind(),
            PyBytes::new(py, &headers).unbind(), PyBytes::new(py, &ordinals).unbind())).collect(), stats, done))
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
        Ok(Self { state: Mutex::new(FrameState { reader: CaptureReader::open_with_policy(path, true).map_err(py_error)?, next: 0, failed: false }) })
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
mod timestamp_reference_tests {
    use super::*;

    #[test]
    fn stable_classification_survives_a_shift_in_median() {
        let mut h = TimestampHistogram::default();
        for day in [0, 0, 0, 10] { h.observe(day * DAY_NS); }
        let initial = h.reference().unwrap();
        for day in [10, 10, 10, 10, 1000] { h.observe(day * DAY_NS); }
        h.validate(initial).unwrap();
    }

    #[test]
    fn unstable_prefix_is_rejected_even_with_final_majority() {
        let mut h = TimestampHistogram::default();
        for _ in 0..REFERENCE_PACKETS { h.observe(0); }
        let initial = h.reference().unwrap();
        for _ in 0..=REFERENCE_PACKETS { h.observe(1000 * DAY_NS); }
        assert!(h.validate(initial).unwrap_err().to_string().contains("Unstable PCAP timestamp reference"));
    }

    #[test]
    fn empty_and_ambiguous() {
        let mut h = TimestampHistogram::default();
        h.validate(None).unwrap();
        h.observe(0);
        h.observe(1000 * DAY_NS);
        assert!(h.reference().is_err());
    }
}
