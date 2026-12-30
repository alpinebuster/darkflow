"""Compare upstream RustiFlow, DarkFlow CLI and the native Python binding.

python python/tests/flow_partition_parity.py \
    --rustiflow-bin path/to/RustiFlow/target/release/rustiflow \
    --darkflow-bin target/release/darkflow \
    --pcap /path/to/capture.pcap

Run after building both CLIs and installing darkflow_native (see ../README.md).
No third-party Python packages are needed besides the native extension.
"""
import argparse
import csv
import datetime as dt
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "darkflow" / "tests" / "data"
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)


def micros(text):
    delta = dt.datetime.fromisoformat(text.replace(" UTC", "+00:00")) - EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def cli_rows(binary, capture, output, settings, threads):
    active, idle, scan = settings
    result = subprocess.run(
        [str(binary), "--features", "rustiflow", "--output", "csv", "--header",
         "--export-path", str(output), "--threads", str(threads),
         "--active-timeout", str(active), "--idle-timeout", str(idle),
         "--expiration-check-interval", str(scan), "pcap", str(capture)],
        capture_output=True, text=True,
    )
    if not output.is_file():
        raise RuntimeError(f"{binary}: no CSV produced\n{result.stderr}")
    with output.open(newline="") as stream:
        rows = Counter(
            ((r["source_ip"], int(r["source_port"]), r["destination_ip"],
              int(r["destination_port"])), int(r["protocol"]),
             micros(r["timestamp_first"]), micros(r["timestamp_last"]),
             r["flow_expire_cause"], int(r["packet_count"]))
            for r in csv.DictReader(stream)
        )
    return rows, result.returncode != 0


def native_rows(df, capture, settings, packet_limit, batch_size):
    active, idle, scan = settings
    reader = df.FlowReader(str(capture), active_timeout=active, idle_timeout=idle,
                           expiration_check_interval=scan, include_udp=True,
                           packet_limit=packet_limit)
    rows = Counter()
    seen = set()
    while True:
        flows, stats, done = reader.read_batch(batch_size)
        for flow_id, proto, endpoints, n, first, last, cause, seq, headers, ordinals in flows:
            assert flow_id not in seen, (capture, flow_id)
            seen.add(flow_id)
            retained = n if packet_limit is None else min(n, packet_limit)
            assert len(seq) == len(df.FEATURE_NAMES) * retained * 8
            assert len(headers) == retained
            ordinal_count = n if packet_limit is None else min(n, max(5, packet_limit))
            assert len(ordinals) == ordinal_count * 8
            assert struct.unpack_from("<Q", ordinals)[0] == flow_id
            rows[(tuple(endpoints), proto, first, last, cause, n)] += 1
        if done:
            break
    assert sum(key[-1] * count for key, count in rows.items()) == stats[1]
    return rows, reader.read_error is not None


def compare(expected, actual, label):
    if expected != actual:
        raise AssertionError(
            f"{label}: missing={list((expected - actual).items())[:5]}, "
            f"extra={list((actual - expected).items())[:5]}"
        )


def wide_timestamp_capture(path):
    """Valid offset beyond i64 ns, with sub-us PCAPNG timestamps."""
    def block(kind, body):
        size = len(body) + 12
        assert size % 4 == 0
        return struct.pack("<II", kind, size) + body + struct.pack("<I", size)

    # Ethernet + IPv4 + an empty UDP datagram (same format as CLI test fixture).
    frame = bytes.fromhex("0200000000020200000000010800"
                          "4500001c00010000401100000a6300010a630002"
                          "9c40003500080000")
    offset = 10_000_000_000
    section = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    options = struct.pack("<HHB3xHHqI", 9, 1, 9, 14, 8, offset, 0)
    interface = block(1, struct.pack("<HHI", 1, 0, 65535) + options)
    ticks = [2_000_003_999, 2_000_003_001]
    records = b"".join(
        block(6, struct.pack("<IIIII", 0, t >> 32, t & 0xffffffff,
                             len(frame), len(frame)) + frame + b"\0\0")
        for t in ticks
    )
    path.write_bytes(section + interface + records)
    return [offset * 1_000_000_000 + t for t in ticks]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rustiflow-bin", required=True, type=Path)
    parser.add_argument("--darkflow-bin", required=True, type=Path)
    parser.add_argument("--pcap", action="append", type=Path, help="custom input; repeatable")
    parser.add_argument("--active-timeout", type=int, default=3600)
    parser.add_argument("--idle-timeout", type=int, default=120)
    parser.add_argument("--expiration-check-interval", type=int, default=60)
    parser.add_argument("--threads", type=int, default=8)
    args = parser.parse_args()
    import darkflow_native as df

    rusti, dark = args.rustiflow_bin.resolve(), args.darkflow_bin.resolve()
    settings = (args.active_timeout, args.idle_timeout, args.expiration_check_interval)
    with tempfile.TemporaryDirectory(prefix="flow-parity-") as tmp:
        tmp = Path(tmp)
        captures = [p.resolve() for p in args.pcap] if args.pcap else sorted(FIXTURES.glob("*.pcap*"))
        wide = tmp / "wide_timestamp.pcapng"
        if not args.pcap:
            times = wide_timestamp_capture(wide)
            captures.append(wide)
        for i, capture in enumerate(captures):
            expected, upstream_error = cli_rows(rusti, capture, tmp / f"{i}-r.csv", settings, 1)
            if not args.pcap:
                assert upstream_error == (capture.name == "nmap_tcp_syn_version_truncated.pcap"), capture
                if settings == (3600, 120, 60) and capture != wide:
                    count = 56 if capture.name == "nmap_udp_version.pcap" else 17
                    assert sum(expected.values()) == count, (capture, expected)
            for threads in sorted({1, args.threads}):
                actual, error = cli_rows(dark, capture, tmp / f"{i}-d-{threads}.csv", settings, threads)
                compare(expected, actual, f"{capture.name}: CLI threads={threads}")
                assert error == upstream_error, (capture, "CLI read status")
            for cap, batch in [(None, 1024), (1, 1)]:
                actual, error = native_rows(df, capture, settings, cap, batch)
                compare(expected, actual, f"{capture.name}: native packet_limit={cap}")
                assert error == upstream_error, (capture, "native read status")
            if capture == wide:
                assert not upstream_error and sum(expected.values()) == 1
                selected = df.FrameReader(str(wide)).read_selected([0, 1])
                assert [frame[1] for frame in selected] == times
                reader = df.FlowReader(str(wide), expiration_check_interval=0)
                flows, stats, done = reader.read_batch(1024)
                assert done and reader.read_error is None and len(flows) == 1
                assert stats == (2, 2, min(times), max(times), 1, 998), stats
            print(f"PASS {capture.name}: {sum(expected.values())} flows; read_error={upstream_error}")


if __name__ == "__main__":
    main()
