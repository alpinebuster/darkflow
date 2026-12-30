# DarkFlow Python binding

The Python extension is an offline adapter around the same `FlowTable`,
`BasicFlow`, packet decoder and `Darkflow` sequence feature used by the
`darkflow` binary. It does not implement a second flow partitioner.

## Build

From the repository root:

```bash
maturin develop --manifest-path python/Cargo.toml --release
```

The extension exports `API_VERSION == 3`, `FLOW_API_VERSION == 6`, and
`FEATURE_NAMES`.

## Flow extraction

```python
import darkflow_native as df

reader = df.FlowReader(
    "capture.pcap",
    include_udp=True,   # Match CLI; False selects TCP only
    packet_limit=256,   # retain this many packets per flow
)

while True:
    flows, stats, done = reader.read_batch(1024)
    for (
        flow_id,
        protocol,
        endpoints,
        full_packet_count,
        first_timestamp_us,
        last_timestamp_us,
        expire_cause,
        feature_bytes,
        tcp_header_bytes,
        ordinal_bytes,
    ) in flows:
        # feature_bytes is a little-endian f64 matrix with shape
        # (len(FEATURE_NAMES), min(full_packet_count, packet_limit)).
        # ordinal_bytes contains little-endian u64 capture-record ordinals.
        pass
    if done:
        break

# A malformed/truncated tail does not discard flows from the valid prefix.
# Check this after draining the reader, even when done is true.
if reader.read_error is not None:
    raise RuntimeError(reader.read_error)
```

Each flow record is:

```text
(
  id, protocol, (source_ip, source_port, destination_ip, destination_port),
  full_packet_count, first_timestamp_us, last_timestamp_us, expire_cause,
  feature_bytes, tcp_header_bytes, ordinal_bytes
)
```

The tuple orientation is the original `BasicFlow` orientation. Flow identity,
direction, TCP state, timeout handling, teardown, and sequence update order
come from the shared RustiFlow-derived implementation. The Python reader uses
the same Ethernet/SLL/single-VLAN decoder and capture-clock policy as the
offline CLI, including the first-interface snaplen rule for PCAPNG.
Flow boundaries always use microseconds; capture statistics and frame timestamps
retain nanoseconds and are returned as Python integers. A zero expiration scan
interval follows CLI semantics. If a capture read error occurs, the reader
finalizes and returns all flows from the valid prefix; `read_error` exposes
the error after the returned batches have been drained.

For a like-for-like comparison, use `include_udp=True`, matching timeout and
scan settings, and **disable CLI early export** (including the example TOML
`early_export = 300`). Early exports are cumulative snapshots, not new flows.
`packet_limit` limits only the retained feature prefix, never the flow lifetime.
Export order can differ across shards; compare flow membership/boundaries, not
row order.

## Original-frame replay

`FrameReader` is a narrow raw-frame accessor for byte-modality adapters such as
NetMamba and NetMamba+. It does not decode packets or assign flows. The
ordinals must be strictly increasing across calls; at most 8192 ordinals may
be requested per call.

```python
frames = df.FrameReader("capture.pcap")
selected = frames.read_selected([0, 4, 9])
# Each item: (ordinal, timestamp_ns, linktype, wirelen, original_frame_bytes)
```

Use `FlowReader` to select flow membership and sequence features first.
`FrameReader` only retrieves the shared capture reader's snaplen-limited bytes
for those ordinals.

## Flow partition regression checks

With both binaries built and the native extension installed, run from the
repository root (no early export, same timeout and protocol policy):

```bash
python python/tests/flow_partition_parity.py \
    --rustiflow-bin ../RustiFlow/target/release/rustiflow \
    --darkflow-bin target/release/darkflow
```

The script compares multisets of oriented endpoints, protocol, first/last
microseconds, expiration cause and full packet count. It checks the bundled
PCAP/PCAPNG fixtures and a wide-timestamp fixture, both uncapped and capped
native reads, and one/multiple CLI workers. Repeat `--pcap PATH` to compare
custom captures instead of the bundled fixtures.
