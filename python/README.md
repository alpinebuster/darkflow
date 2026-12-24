# DarkFlow Python binding

This offline extension is built from the DarkFlow checkout. It shares the CLI's
capture reader, packet decoder and sequence field implementation; its own Cargo
workspace/lockfile avoids linking the CLI, eBPF, Arrow, or Tokio dependencies.

```sh
# From the DarkFlow repository root, with the desired Python 3.12+ environment active:
python -m pip install ./python
python -c 'import darkflow_native as d; print(d.FEATURE_NAMES)'
```

Maturin builds the `darkflow_native` extension with PyO3's CPython stable ABI
(minimum Python 3.12). Build locally from the full checkout so shared Rust source
files and the `common` crate are present. Use stable Rust as pinned by the root
`rust-toolchain.toml`. No realtime prerequisites are needed.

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

The binding preserves HyperTor-compatible filtering and does not impose the
DarkFlow CLI's flow expiration policy. It is not a standalone flow exporter.
