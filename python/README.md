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
    include_udp=False,   # TCP only; True also admits UDP and ICMPv4/v6
    packet_limit=256,   # retain this many sequence rows per flow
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
offline CLI. If a capture read error occurs, the reader finalizes and returns
all flows from the valid prefix; `read_error` exposes the error after the
returned batches have been drained.

## Exact original-frame replay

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
`FrameReader` only retrieves the original capture bytes for those ordinals.
