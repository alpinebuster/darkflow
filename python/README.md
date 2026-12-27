# DarkFlow Python binding

This offline extension is built from the DarkFlow checkout. It shares the CLI's
capture reader, packet decoder and sequence field implementation; its own Cargo
workspace/lockfile avoids linking the CLI, eBPF, and Arrow dependencies.
The flow-level API uses the shared FlowTable with a minimal Tokio runtime.

```sh
# From the DarkFlow repository root, with the desired Python 3.11+ environment active:
python -m pip install ./python
python -c 'import darkflow_native as d; print(d.FEATURE_NAMES)'
```

Maturin builds the `darkflow_native` extension with PyO3's CPython stable ABI
(minimum Python 3.11). Build locally from the full checkout so shared Rust source
files and the `common` crate are present. Use stable Rust as pinned by the root
`rust-toolchain.toml`. No realtime prerequisites are needed. The same cp311-abi3 wheel can be
installed in supported CPython 3.11 and newer environments; install it into
each environment that runs extraction.

```python
import darkflow_native as df

reader = df.PcapReader("capture.pcap", include_udp=True,
                       flow_mode="cicflowmeter", with_native=False)
while batch := reader.read_batch(4096):
    for time_ns, decoded, native in batch:
        if decoded is None:
            continue
        version, protocol, src, dst, sport, dport, flags, isn, header_bytes, row = decoded
        # row is the canonical 15-column packet feature row.
        # row[0] = +1, row[2] = 0 are placeholders; the caller's flow
        # partition policy supplies direction and cumulative relative time.
```

`FEATURE_NAMES` specifies the exact row order; `API_VERSION = 2` is the bridge
contract. `time_ns` is the capture epoch timestamp in integer nanoseconds.
`decoded=None` means filtered/unsupported IP protocol; it still contributes
to capture statistics. `with_native=True` returns `(linktype, wirelen, bytes)`
for accepted packets, otherwise `native=None`. The TCP/IP header length is zero
when unknown or not safe to merge. A zero batch means EOF. A read error raises
`RuntimeError`; never publish a partial cache after an error. Batch size is
bounded (1–8192); native-frame batches may return early around 8 MiB. Use one
reader per capture and consume batches in order.

The packet-level API preserves HyperTor-compatible filtering and does not
impose the DarkFlow CLI's flow expiration policy.


## Native flow-level API (FLOW_API_VERSION=4)

```python
import numpy as np
import darkflow_native as df

reader = df.FlowReader("capture.pcap", active_timeout=120,
                       idle_timeout=30, expiration_check_interval=5,
                       include_udp=False, packet_limit=None)
done = False
while not done:
    flows, stats, done = reader.read_batch(1024)
    for fid, proto, full_n, first_us, last_us, cause, data, headers, ordinals in flows:
        x = np.frombuffer(data, dtype="<f8").reshape(15, -1)
        # x is in FEATURE_NAMES order and contains the native PacketSequence.
        print(fid, proto, full_n, x.shape, cause)
```

`FlowReader` uses the CLI's `FlowTable`, `Darkflow`, `BasicFlow`, and
`PacketSequence`. The binding-specific `NativeFlow` wraps `Darkflow` only to
track the full packet count, prefix header sizes, and capture record ordinals.
No Python flow partitioner, CSV, subprocess, eBPF, or Arrow is involved.
The capture clock triggers sweeps before packet decoding and at EOF, like the
CLI offline dispatcher; early snapshots are disabled. It uses one flow table
and one thread, not the CLI's parallel sharded export ordering.

* `fid`: zero-based capture record ordinal of the first arriving accepted
  packet. Stable across runs, independent of hash-map iteration/export order.
* `proto`: TCP (6) by default. `include_udp=True` opts into the legacy UDP
  (17), ICMPv4 (1), and ICMPv6 (58) flow set as well. Tor/LEXNet should leave
  it false because the dataset's Tor traffic is TCP.
* `full_n`: entire flow packet count, even after the sequence prefix cap.
* `first_us`, `last_us`: min/max packet timestamps at native microsecond precision.
* `cause`: native `FlowExpireCause::as_str()`.
* `data`: feature-major contiguous little-endian float64 bytes, shape `(15, n)`.
  By default `n=full_n`; `packet_limit=k` retains `min(k, full_n)` only, but
  does not shorten flow lifetime or statistics. Sequence rows preserve capture
  order and use the same microsecond `saturating_sub` timestamp as Rust's
  `PacketSequence` (a timestamp regression produces elapsed time zero).
* `headers`: `n` bytes, conservative IPv4 IP+TCP header sizes (zero if unsafe).
* `ordinals`: little-endian uint64 capture record ordinals, retaining at least
  the first five packets or the feature prefix, whichever is larger.
* `stats`: `(packet_count, accepted_packet_count, first_ns, last_ns,
  timestamp_regressions, max_backward_ns)` over the capture; first/last may be
  None if empty. `reader.protocol_packet_counts` returns `(tcp, udp, icmp,
  icmpv6)` accepted-packet counts, and `reader.pending_flow_counts` returns
  `(active_flow_table_entries, completed_flows_waiting_for_python)`.
  `done` indicates EOF **and** all exported flows drained.
  An empty batch with `done=False` means reading is still in progress.

Timeouts use the same `FlowTable` strict whole-second `>` rule in both the
native and Scapy fallback paths (e.g. idle=30 expires at 31 seconds); zero is
not a disabled timeout. The Python `FlowReader` defaults to active=120,
idle=30, and sweep interval=5 seconds. A
new SYN does not split a live tuple. After expiry, TCP reset, or acknowledged
FINs, the next packet of that tuple can create a new flow without a SYN.
This ABI uses the capture timestamps directly and does not provide a
timestamp-quarantine API. The binding uses strict, linktype-aware PCAP/PCAPNG
reading, including per-interface snaplen, unlike the CLI's more permissive
frame/snaplen heuristics. Like the CLI, FlowReader discards a parser-classified
incomplete final record after the existing record checks, then exports all
remaining flows. After `done=True`, `reader.truncated_tail_offset` is the byte
offset of that discarded record, or `None` for a normal EOF. The statistics
and ordinals count complete records only. Other parsing errors still raise
`RuntimeError`; PcapReader and FrameReader keep strict EOF handling. Compare ordinary captures with the same protocol and timeout settings for sequence parity; output ordering and unusual encapsulations
may differ. Expiration sweeps may queue multiple finalized flows; the batch
limit bounds Python output, not the number of simultaneously live flows.

For native-byte replay, `FrameReader(path).read_selected([ordinal, ...])`
returns `(ordinal, time_ns, linktype, wirelen, frame_bytes)` for strictly
increasing capture ordinals across calls (max 8192 per call). It does not
repartition flows. Frame membership comes from the recorded native ordinals.

Rebuild the binding after changing shared Rust sources. `API_VERSION=2` identifies the packet-level API; `FLOW_API_VERSION=4` gates
the TCP-only-by-default native flow API independently.
