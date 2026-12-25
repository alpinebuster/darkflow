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

`FEATURE_NAMES` specifies the exact row order; `API_VERSION = 1` is the bridge
contract. `time_ns` is the capture epoch timestamp in integer nanoseconds.
`decoded=None` means filtered/unsupported transport packet; it still contributes
to capture statistics. `with_native=True` returns `(linktype, wirelen, bytes)`
for accepted packets, otherwise `native=None`. The TCP/IP header length is zero
when unknown or not safe to merge. A zero batch means EOF. A read error raises
`RuntimeError`; never publish a partial cache after an error. Batch size is
bounded (1–8192); native-frame batches may return early around 8 MiB. Use one
reader per capture and consume batches in order.

The packet-level API preserves HyperTor-compatible filtering and does not
impose the DarkFlow CLI's flow expiration policy.


## Native flow-level API (FLOW_API_VERSION = 9)

```python
import numpy as np
import darkflow_native as df

reader = df.FlowReader("capture.pcap", active_timeout=120,
                       idle_timeout=5, expiration_check_interval=5,
                       include_udp=True, packet_limit=None)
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
* `proto`: TCP (6) or UDP (17). The Hypertor transport contract excludes ICMP
  even though the CLI can export it. `include_udp=False` removes UDP.
* `full_n`: packet count assigned to this exported flow up to its lifetime boundary, even after the sequence prefix cap.
* `first_us`, `last_us`: min/max packet timestamps at native microsecond precision.
* `cause`: native `FlowExpireCause::as_str()`.
* `data`: feature-major contiguous little-endian float64 bytes, shape `(15, n)`.
  By default `n=full_n`; `packet_limit=k` retains `min(k, full_n)` only, but
  does not shorten flow lifetime or statistics. Signed/regressing native
  relative timestamps are not changed by the binding.
* `headers`: `n` bytes, conservative IPv4 IP+TCP header sizes (zero if unsafe).
* `ordinals`: little-endian uint64 capture record ordinals, retaining at least
  the first five packets or the feature prefix, whichever is larger.
* `stats`: `(packet_count, accepted_packet_count, first_ns, last_ns,
  timestamp_regressions, max_backward_ns)` over the capture; first/last may be
  None if empty. `done` indicates EOF **and** all exported flows drained.
  An empty batch with `done=False` means reading is still in progress.
  Accepted counts assigned transport packets; the cumulative getter
  `discarded_continuation_packet_count` counts deliberately ignored old tails.
  The decoded transport total is the sum of the two.

Timeouts are unsigned whole seconds with the CLI's strict `>` rule; zero is
not a disabled active/UDP idle timeout. In the offline FlowReader, TCP is not
retired merely because of a 5-second activity gap: it retains its original
connection prefix until active timeout, normal termination, a distinguishable
new handshake, or EOF. `idle_timeout` controls UDP session boundaries only.
After active expiry or TCP termination, old TCP continuation packets are
ignored until a new handshake is observed. These admission/expiry policies
are binding-specific; the standalone CLI is unchanged. The binding uses strict, linktype-aware PCAP/PCAPNG
reading, including per-interface snaplen, unlike the CLI's more permissive
frame/snaplen heuristics. Like the CLI, FlowReader discards a parser-classified
incomplete final record after the existing record checks, then exports all
remaining flows. After `done=True`, `reader.truncated_tail_offset` is the byte
offset of that discarded record, or `None` for a normal EOF. The statistics
and ordinals count complete records only. Other parsing errors still raise
`RuntimeError`; PcapReader and FrameReader keep strict EOF handling. Compare sequences for captures with matching membership; CLI and binding
flow counts can differ because of the offline TCP policy. Output ordering and
unusual encapsulations may also differ. Expiration sweeps may queue multiple finalized flows; the batch
limit bounds Python output, not the number of simultaneously live flows.

For native-byte replay, `FrameReader(path).read_selected([ordinal, ...])`
returns `(ordinal, time_ns, linktype, wirelen, frame_bytes)` for strictly
increasing capture ordinals across calls (max 8192 per call). It does not
repartition flows. Frame membership comes from the recorded native ordinals.

Rebuild the binding after changing shared Rust sources. `API_VERSION=1` and
`PcapReader` remain compatible with the existing packet-level integration;
`FLOW_API_VERSION=9` gates the new API independently.

Flow API v2 separates TCP generations before assigning a new SYN to the active
flow: a bare SYN with a different initial sequence number/direction (or after a
midstream start) exports the old flow as `TCP New SYN`; a same-direction SYN
with the original ISN is retained as a retransmission. If the first packet is
a SYN-ACK, its ACK number also allows matching a reordered initiating SYN. The new instance has
its own first capture-record ordinal. Each reader owns a fresh FlowTable.
Timeout, FIN/RST completion, packet prefix and frame replay are unchanged.

Flow API v4 uses bounded offline experiment defaults (active 120s, idle 60s, sweep 5s). The CLI defaults are unchanged. Sweeps and EOF use the greatest observed capture timestamp; raw packet timestamps and native sequence features are unchanged. `pending_flow_counts` exposes active and queued finalized flow counts for progress diagnostics.


Flow API v6 (offline FlowReader only) separates timeout export from creating a
new sample. Defaults: active 120s, idle 5s, sweep 5s. A capture-local history
survives TCP exports; a same-tuple packet without distinct handshake evidence
cannot create a new sample after export. A first-seen tuple may start
midstream; FIN/RST, idle expiry and active expiry all use this admission guard.
UDP can reopen after an actual idle gap, including time since discarded
packets. The general CLI retains its original timeout-window behavior.

### Extreme timestamp quarantine (flow API 9)

The offline reader decodes at most the first 4096 records into bounded scalar
feature storage and uses their packet-weighted median UTC day as the reference.
It drains this prefix in record order and continues the same capture reader;
no reopening or second decoding pass is needed. Records more than 180 UTC days
from the reference are outliers. At EOF the full date histogram must have a
strict majority in its own median window, and the normal/outlier classification
of every observed day must agree with the prefix reference. Otherwise reading
fails without returning done=true; provisional batches must not be published. Their original time never advances the capture clock. Flow
membership is resolved in capture order using a trusted surrogate time;
the entire associated flow instance is invalid. Batch outputs are provisional:
after `done=true`, exclude every ID in `reader.timestamp_quarantined_flow_ids`,
including IDs exported in earlier batches. `timestamp_outlier_packet_count`
counts all outlier records, including nontransport records. The capture
statistics count all records, while their first/last times exclude outliers.
HyperTor applies this quarantine before publishing its raw cache.
