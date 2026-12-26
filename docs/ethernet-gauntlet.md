# Realtime benchmark procedure

<<<<<<< HEAD
Use Tier 2 whenever two dedicated Linux machines are available. Keep development measurements and reference results separate.

| Tier | Setup | What it measures |
| --- | --- | --- |
| 1 · Local virtual | [Replay and veth](profiling/README.md) | Development, profiling and regression checks within the local CPU budget |
| 1 · Local physical | [Home NICs and iperf3](benchmark-history.md) | End-to-end smoke tests up to 1 Gb/s |
| 2 · Reference | Independent pktgen sender and DarkFlow receiver connected NIC to NIC | Delivered wire load, capture losses and finalized packet counts |
=======
Use [Tier 1](profiling/README.md) for local profiling and [home NIC checks](benchmark-history.md).
Reserve Tier 2 for dedicated physical hosts.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

## Tier 2 setup

Keep management on separate interfaces. Verify peer MACs, negotiated speed
and duplex at **both** ends with `ip` and `ethtool`. Record firmware, driver,
MTU, PCIe width, pause settings, queues, RSS, offloads and CPU topology.
Use isolated links. Direct steering diverts traffic from Linux and pktgen
start/stop affects the whole network namespace. Reserve it exclusively.

Protect **both** hosts even with capture off. Linux can forward test frames
through its default gateway during calibration, steering misses and shutdown.
Before each window the controller rejects bridge/bond members, possible
default interfaces and unguarded forwarding. Inspect without sending traffic
with `python3 -B calibrate.py --check-isolation "$dev"` in each workdir.
The local gauntlet applies the same checks to both ports.
This read-only check cannot establish physical isolation or audit local
delivery, NAT, BPF or out-of-band forwarding.

Use a dedicated non-routing pair. On forwarding hosts reserve a free rule
priority after the standard local lookup and before any other lookup on
each test interface. For example, after checking `ip -4 rule` and `ip -6 rule`
and setting `dev` and `priority` on each host, run

```bash
sudo ip -4 rule add priority "$priority" iif "$dev" to 198.18.0.0/15 blackhole
sudo ip -6 rule add priority "$priority" iif "$dev" to 2001:db8::/32 blackhole
```

Also drop both synthetic prefixes at test-port ingress before local delivery.
Keep the health-check addresses distinct. Verify drop counters with low-rate
test frames and unchanged `IpForwDatagrams` and `Ip6OutForwDatagrams` via
`nstat -az`. Stop on drift. After all traffic ends, remove only the rules
you added using the same selectors with `del` in place of `add`.

From the repository root in Bash, set SSH aliases `SENDER`, `RECEIVER`,
test ports `TX`, `RX`, and an existing remote `WORKDIR` on each host.
Use Python 3.10+, noninteractive sudo, ethtool and mlx5-style physical counters
including FCS and size buckets. Set `SENDER_LINK_LOCAL` to TX’s link-local
IPv6 address without the zone, or omit `--prime` when unavailable.
Skip modprobe if pktgen is already loaded or using verbs TX.
Synchronize the benchmark worker and its three helper scripts on **both**
hosts after each update. An older receiver may omit full export validation.

```bash
cargo xtask ebpf-ipv4 --release
cargo xtask ebpf-ipv6 --release
cargo build --release --locked -p darkflow
for host in "$SENDER" "$RECEIVER"; do
  scp scripts/ethernet/{benchmark,calibrate,gauntlet,metrics}.py "$host:$WORKDIR/"
done
scp target/release/darkflow target/bpfel-unknown-none/release/darkflow-ebpf-ipv{4,6} \
  "$RECEIVER:$WORKDIR/"
ssh "$SENDER" sudo -n modprobe pktgen

bench=(python3 -B scripts/ethernet/benchmark.py
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX"
  --workdir "$WORKDIR" --prime "$SENDER_LINK_LOCAL")
root="report/benchmarks/tier2-$(date -u +%Y%m%dT%H%M%SZ)"
"${bench[@]}" --rate 1 --repeat 1 --require-complete --out "$root/smoke"
"${bench[@]}" --rate 100 --out "$root/reference"
```

Use a fresh result path. Remove pktgen with `sudo -n modprobe -r pktgen`
on TX only if you loaded it and no other user has attached. Keep failed
runs. Save the command, hashes of binaries and scripts, raw counters,
affinities, frame sizes, IP versions, tuple count, export and durations.
With explicit receiver placement, `summary.json` records `capture_pid`,
`polling_tids` in `polling_cpus` order and `auxiliary_tids` at readiness.
Sample during capture to identify threads created later. Placement and
wire observer timestamps use the receiver's monotonic clock. The observer
window includes setup and drain around the sender interval.

## Defaults and workload

`benchmark.py` runs three five-second pairs by default. A passing
capture-off calibration starts a full-feature CSV ingress capture.
Use `--calibrate-only` for generation, `--repeat` for pairs and `--seconds`
for length. Alternate builds, repeat 30–60 s comparisons, qualify promising
rates for at least five minutes and run longer endurance checks.

<<<<<<< HEAD
On an isolated path that loses reverse forwarding state during a long
one-way trial, try `--seconds 300 --calibration-seconds 10 --refresh-prime-at 150`
with `--prime`. This repeats one link-local ping from RX to TX about 150 seconds
after launching the live sender command. Calibration keeps its initial ping
only. The controller records timing, status and ping output in
`N-capture/refresh.json`. A diverted reply can cause a ping timeout, so the
controller checks that one request was transmitted and that the command
finished before the sender returned. A failed or late refresh disqualifies
the trial. Report this option and any extra physical frames. All test-packet
and wire checks still apply.

The sender selects up to 32 CPUs from its affinity set, one per available TX queue. Override with `--cpus 0,1,2,3`. Keep `--burst 1` for independently randomized packets. Larger bursts share a packet within a group, changing tuple locality and arrival spacing. Label them separately. At 512 B and 200 Gb/s, try `--size 512 --burst 4` if single-packet pacing cannot deliver the target.

To reduce Linux pktgen overhead while keeping single-packet pacing, try
`--pktgen-unshared --pktgen-no-timestamp`. Both controls are optional.
The first selects [unshared buffers](https://docs.kernel.org/networking/pktgen.html#disable-shared-skb)
with `flag !SHARED` and requires `--burst 1`. The second selects
`flag NO_TIMESTAMP` to skip the [pktgen payload timestamp](https://github.com/torvalds/linux/blob/v6.8/net/core/pktgen.c).
DarkFlow uses the receiver clock for feature timing. These options work
with either receiver and require the Linux pktgen sender. The controller
checks the flags in every worker report for both measurement windows.
A missing worker or flag mismatch disqualifies that load. Compare with
the default sender at the same target rate and report the settings used.

| `--size` | Ethernet frame bytes including FCS × packet share |
| --- | --- |
| caida-b (default) | 81 × 43%, 248 × 13%, 753 × 4%, 1247 × 8%, 1503 × 32% |
| caida-a | 85 × 28%, 255 × 8%, 741 × 4%, 1286 × 14%, 1490 × 46% |
| jumbo | 9018 × 100% (set MTU ≥9000 on both ports first) |
| mtu | 1518 × 100% |
| 512 | 512 × 100% |
| 364 | 364 × 100% |
| mix-364 | 100 × 50%, 250 × 20%, 500 × 10%, 622 × 10%, 1518 × 10% |
| 256 | 256 × 100% |
| min | 64 × 100% |

Tier 2 also accepts an integer from 64 to 9018 for `--size`. For example,
`--size 230 --rate 200` targets 100 Mpps including preamble and gap.
For lengths above 1518, both ports need MTU at least the requested frame
length minus 18 bytes. Stream profiles require at least 79 bytes to fit
Ethernet, IPv6, TCP, one data byte and FCS. Their TCP control frames can be
shorter. Deploy the same versions of `gauntlet.py`, `calibrate.py` and
`benchmark.py` on both hosts before using custom sizes.

At 200 Gb/s, `--size 364` targets 65.104 Mpps. This slightly exceeds the 65.020 Mpps needed at 800 Gb/s with 1518-byte frames. It exercises the packet rate only. The physical, PCIe and memory byte rates still reflect a 200 Gb/s link. Record burst size alongside packet rate.

Repeat with `--size mix-364` to exercise five distinct physical RX size
buckets at the same mean data-frame length. This synthetic mix makes
length statistics vary within a flow. With `mixed-sessions`, short TCP
control frames replace some data frames and raise the actual packet rate.
The benchmark adjusts its expected mean and histogram using their counts.

[CAIDA-derived mixes](backbone-packet-size-research.md) approximate frame sizes only. Tier 2 generates IPv4 UDP from 198.18.0.1 port 9 to 198.19.0.1 with randomized destination ports in the 10000–65535 range. Each frame occupies 20 additional byte-times for preamble and gap. Keep the same traffic settings, direction, offloads and capture configuration across builds.

## Reproducing the 200 Gb/s ladder

From the repository root, print the reference commands for your workspaces.
Set `PRIME` to the sender's link-local IPv6 address on the test interface.

```bash
python3 scripts/ethernet/ladder.py reference --out results/reference \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --prime "$PRIME"
```

The script prints shell commands without opening a connection. It assumes
two Linux hosts with 16 physical cores, SMT siblings numbered 16–31 and
the receiver's two cache domains split at cores 8 and 24. Check CPU
placement before running the commands. Use matching scripts, a rebuilt
eMPW sender and a direct receiver with staged lookup. See the [direct
receiver](#optional-direct-receiver) and [sender](#multi-packet-transmit)
instructions below.

Run one pair at a time. Check both windows, discard counters, PAUSE and
session validation before moving on. `--require-complete` detects loss
in qualified trials. It does not enforce a zero-PAUSE criterion.

| Stage | What changes |
| --- | --- |
| `reference` | 300k mixed sessions with CSV queues of 4096, 12288, 12288 and 4096 |
| `rates`, `widerates` | 120–200 Gb/s at 300k or 600k |
| `tuples`, `extension` | 30k–300k UDP and mixed sessions, then 400k–600k mixed sessions |
| `frames` | Fixed 364, CAIDA A and B, MTU and continuous streams. The CAIDA mixes include data frames too small for tags. |
| `turnover`, `sessions` | One- and three-second active timeout controls or 1024 down to 64 packets per TCP session |
| `windows`, `options`, `visibility` | Advertised windows, TCP header variations or 5 ms file size probes |
| `retention` | Longer 100k mixed and 300k UDP controls |
| `sustain` | 60 seconds and two 300-second runs at each of 300k and 600k |
| `packet-rate` | Higher packet rates with fixed frames down to 172 bytes. Keep these separate from `mix-364`. |

For `sustain`, stop increasing the duration for a size that failed the
previous check. At more than 300k tuples the plan reserves 24,576 entries
per queue, doubles receive depth to 2,097,152 strides and uses 16,384 CSV
slots per encoder. The packet-rate screen also uses this deeper receive
queue. All long one-way runs include a timed reverse prime.

## Interpreting a trial

The workstation saves a manifest, TX reports, RX deltas and summary JSON in each baseline and capture directory. The receiver keeps the export and logs under the recorded `remote_dir`. Copy these off temporary hosts before expiration.

- `qualified` measures offered load. Require zero generator errors, packet rate, wire rate and mean size within 1% of target, and packet count differences within 0.1% per hop from the generator to physical TX to physical RX. The frame histogram must sum to the physical RX packet count. Each bucket must be within 0.5 percentage points of its expected share, including buckets with an expected share of zero. Several sizes can share a bucket.
- `host_gap` and `buffer_misses` describe receiver delivery. Compare with classifier matches, ring drops and submissions. Physical counters can include background traffic.
- `coverage` divides test packets in the final file by successful sends. For TC, `reconciled` checks matches against submissions plus drops and all exported packets against submissions. A reconciled trial can still lose packets. Totals alone cannot detect offsetting duplicates and omissions.
- `complete` additionally requires qualified load, reconciliation, zero reported RX buffer misses, ring drops, physical RX discards and priority buffer or congestion discards, and exactly as many finalized test packets as successful sends. Review physical counter differences separately for background traffic.
- `priority_discards` sums available mlx5 `rx_prioN_buf_discard` and
  `rx_prioN_cong_discard` counters. A port can drop packets before any
  receive queue runs out of buffers. Keep these counters separate from
  queue misses. Inspect `tx_pause_ctrl_phy` on RX as well. Pause can
  throttle the offered load even with healthy TX workers.
- Add `--wire-samples` for `wire-samples.json` and `wire-intervals.json`
  in each baseline and capture directory. Update the scripts on both
  machines together with the controller. During calibration a receiver
  helper reads only port statistics. It never starts DarkFlow. Both
  windows sample physical counters approximately once per second and
  divide differences by measured elapsed time between probe midpoints.
  When available, `priority_discards` reports buffer and congestion losses
  for that interval. Each counter is checked for resets before summing.
  `netdev_buffer_misses` measures kernel receive queue misses when available.
  With verbs ingress, each live interval also reports `port_buffer_misses` from
  the port-wide out-of-buffer counter. Compare those changes with CSV growth
  to locate stalls. The complete capture counter covers a wider interval.
  Each series starts at receiver readiness. The first and last intervals may
  include quiet time. Short-term counter refresh and probe overhead limit
  precision. The whole-window qualification still uses independent endpoint
  counters and the sender's measured duration. A counter decrease
  invalidates the run. For single-direction trials, `rx-counters.json`
  preserves both endpoint readings even on a decrease. The
  [Linux 6.8 mlx5 counter](https://github.com/torvalds/linux/blob/v6.8/drivers/net/ethernet/mellanox/mlx5/core/en_stats.h#L258)
  for `rx_out_of_buffer` is 32 bits. It can wrap during capture-off
  calibration. Checking intermediate samples can catch a decrease even
  when the final reading exceeds the initial one. An interval with at least
  2³² frames and a buffer counter is too wide to rule out a full wrap and
  fails validation. Compare physical and netdev packet deltas, keep the
  failed attempt and repeat in a fresh directory. The runner never assumes
  a decrease is a wrap or adds an inferred number of missing packets.
- By default each capture-off window lasts as long as its capture. At very
  high packet rates the kernel can miss billions of packets while DarkFlow
  is detached. Use `--calibration-seconds 20 --seconds 300 --wire-samples`
  to qualify the sender for 20 seconds before each five-minute capture.
  The runner records the actual requested duration in each window's
  `case.json` and rechecks the load over the entire live interval. Report
  both durations. A short calibration alone establishes performance only
  for that window. Both options accept 1–300 seconds. A calibration-only
  run uses `--seconds`.
- Add `--latency` to sample feature-update age every 1,021 packets per shard. The log2 histogram uses microseconds (bin 0 includes zero). `before_detach` includes the quiet interval between generator stop and capture shutdown. Check the histogram and maximum as well as `during_shutdown` to detect backlog.
- With `--verbs-queues N`, add `--age-bound` to cover every parsed packet.
  It enables `--latency` and reports `age_bounds` in `summary.json`.
  `upper_us` is the maximum of the [group bounds](profiling/verbs.md#feature-age-bounds).
  `packets_by_bound` is a log2 histogram weighted by packets. The runner
  checks coverage across all queues and rejects a bound below an observed
  sample. This measures completion of flow updates, excluding any later
  wait for flow expiry and CSV output.
- For direct verbs CSV, `--csv-visibility-ms 5` starts a receiver-side
  thread to sample file size through shutdown. Choose 1–1000 ms. Compare
  against a run without this extra work. Each `csv-visibility.json` sample
  contains the hardware clock in microseconds before and after the size
  query, then the size in bytes. Use the actual clock readings for bounds.
  Scheduling can make the interval longer than requested.
  Add `offset_us` to either reading for the time base of CSV timestamps.
  If a row's newline first fits in sample `j`, the preceding sample's
  first clock reading and sample `j`'s second reading bracket visibility.
  Subtract the final packet time for a TCP termination delay. Keep
  shutdown rows separate because they can remain active until detachment.
  File size measures visibility through the page cache. It gives no disk
  durability guarantee.
- To exercise live CSV writing, try `--seconds 30 --active-timeout 4`.
  DarkFlow expires an active flow once its age in whole seconds is greater
  than the threshold. Each packet belongs to one finalized record. The
  runner sums multiple records per tuple and reports `test_rows`,
  `active_rows` and `active_packets` for the generated traffic. The last
  two count only records with an active timeout. `csv_size_samples` pairs
  seconds since capture readiness with file size, including headers and
  incidental flows. `bytes_before_stop` is sampled just before Ctrl-C.
  The sender starts later than the receiver and ends before this final
  sample. Buffered writes can delay visible growth.
- Set `--csv-queue-capacity N` to change `DARKFLOW_TEXT_QUEUE_CAPACITY`
  on the receiver. The default is 256 pending records per encoder. For
  synchronized expiration, try room for one active set per queue and
  compare peak RSS, live file growth, update latency and misses. A deeper
  queue cannot correct a sustained deficit in writing throughput.
- Exit 2 flags an unqualified load. Exit 3 flags failed reconciliation. A failed baseline skips that repetition's capture. Keep all trials and report measured Gb/s, Mpps, loss and duration. Short trials establish neither sustained performance nor per-second pacing stability.
- Add `--require-complete` for a lossless acceptance test. If the load and
  reconciliation checks pass, exit 4 flags any capture with `complete=false`,
  including either direction of a duplex trial. The runner still finishes
  all repetitions. Exit 3 takes precedence over 2, and both take precedence
  over 4. The default allows reconciled losses for capacity sweeps.
  `--calibrate-only` skips capture and cannot use this check.

### Parquet readback

The Tier 2 controller defaults to `--export csv`. To test the CLI's default
Parquet writer, use `--export parquet`. This requires Python 3.11 or later
on the workstation and receiver, and DuckDB on the workstation only. For
example, run the following in the same shell as the setup commands.

```bash
uv run --no-project --with duckdb python -B scripts/ethernet/benchmark.py \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --prime "$SENDER_LINK_LOCAL" --rate 1 --repeat 1 \
  --export parquet --parquet-queue-capacity 4096 --out "$root/parquet"
```

Omit `--parquet-queue-capacity` to project each flow directly on the
table worker. A positive value enables one bounded projection task per
shard and the controller checks the requested capacity in the capture log.
Start with room for one expiration burst per shard. Budget space for
the records in those queues as well as the Parquet compression jobs.

After both traffic and capture have stopped, the controller downloads
`flows.parquet` into the capture directory for that direction. It verifies
the file size and SHA-256, records the 203-column schema fingerprint and
extracts only the columns needed by the CSV packet and session checks.
The full Parquet file remains on both the controller and receiver. Allow
additional local space for a temporary CSV of the selected columns.
The JSON keys `csv_packets` and `csv_size_samples` retain their existing
names for both formats. They refer to the packet total in the final export
and to live file size samples for the selected format.
=======
* Rates use Gb/s and Mpps. A `--size` of 64–9018 includes FCS. Add 20
  byte-times for preamble and gap. Check MTU for jumbo traffic. The
  [variable profiles](profiling/README.md#variable-frame-sizes) model size only.
* Default Linux pktgen sends IPv4 UDP to randomized destination ports.
  Select workers with `--cpus 0,1`. Label shared-tuple `--burst` runs
  separately from single-packet pacing. `--pktgen-unshared` requires burst
  1. `--pktgen-no-timestamp` skips the sender’s payload timestamp.
  Qualification checks each worker’s interface, queue, flags and burst.
  Worker windows must overlap. Rates span the earliest start to the last stop.
* `--prime` sends a reverse ping before each window. For one-way IPv4 UDP
  compare cold starts with `--warmup-udp`, four 64-byte frames on ports
  10 and 9001 at 25 ms spacing before capture and counters. Keep both
  conditions. The recorded warm-up count measures submissions.
* For paths with aging forwarding state, test `--seconds 300
  --calibration-seconds 10 --refresh-prime-at 150` with `--prime`.
  For endurance runs use `--refresh-prime-every 150` instead of a single pulse.
  Inspect `refresh.json` per link. The request must transmit during live
  load. A diverted reply can leave ping waiting. Record reverse traffic
  and any extra frames. Incidental transmissions can refresh state too.
* Calibration and pktgen accept 1–300 s. Live verbs TX accepts 1–3600 s.
  Calibration defaults to the live duration up to 300 s. Longer trials
  enable wire intervals and default to at most 10 s of calibration,
  reduced at high rates to stay below 2³² minimum frames. Always report
  both durations. The controller checks the offered load in each.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

## Optional direct receiver

Use [verbs ingress](profiling/verbs.md) only on isolated mlx5 ports.
Deploy a matching `--features verbs-ingress` build and pass `--binary NAME
--verbs-queues N`. Sender and receiver backends are independent.

<<<<<<< HEAD
For multi-packet reception add `--verbs-striding 1048576x64`. This sets the
receiver's `DARKFLOW_VERBS_STRIDING` and checks the requested queue count,
strides per queue and bytes per stride against the receiver log. A missing
or inconsistent layout invalidates the run. Review the
[memory requirements](profiling/verbs.md#multi-packet-receive-queues)
before increasing depth. Each frame still has its own completion. This
option works independently of the sender and `--verbs-empw`.
To compare burst tolerance, alternate the same receiver binary with
`--verbs-striding 1048576x64` and `--verbs-striding 2097152x64`. Keep
`--age-bound --wire-samples` enabled. Check the first interval with
misses, the maximum age, packets processed during shutdown and the
live file size across multiple waves of closing sessions.

To compare completion order with bounded hardware timestamp ordering, repeat
the trial with `--reorder-ns 1024`. This sets `DARKFLOW_VERBS_REORDER_NS` on
the direct receiver. The default is zero. With ordering enabled the controller
checks that every queue drained and records combined `late` and `forced`
counts in `summary.json`. Check [the window limits](profiling/verbs.md#closely-spaced-packets)
and compare feature age, TCP session counts and packet accounting.

Pollers normally take the first N allowed logical CPUs. Use `--rx-cpus`
with one distinct CPU per queue to compare cache domains, for example
`--verbs-queues 8 --rx-cpus 0,1,2,3,8,9,10,11`. The controller checks the
child's existing masks after startup and changes only its threads before
traffic begins. `--separate-aux` confines the other receiver threads to
the remaining CPUs. Record the SMT topology too. Logical CPUs on the same
core still share execution resources. On two groups of eight cores with
SMT siblings 16 IDs apart, the following choice leaves both threads of
cores 7 and 15 for other receiver work.

```bash
--verbs-queues 28 --separate-aux \
  --rx-cpus 0,1,2,3,4,5,6,8,9,10,11,12,13,14,16,17,18,19,20,21,22,24,25,26,27,28,29,30
```

On a fully occupied receiver, compare the default scheduler settings with
`--poll-nice -5`. The privileged controller applies and verifies the Linux
nice value on the polling threads before traffic starts. The setting lasts
only for those threads. The default leaves priorities unchanged. Increasing
poller priority can reduce preemption while a queue fills, but can also delay
the encoders and control process. Check live CSV growth, final counts and
the tail of the feature age distribution across repeats.

Use `--runtime-workers 2` to set the receiver's `TOKIO_WORKER_THREADS`.
This controls runtime scheduling independently of the polling queue count.
`--staged-lookup` sets `DARKFLOW_EXPERIMENT_STAGED_FLOW_LOOKUP=1` and
requires a Linux x86-64 build with `--features staged-flow-lookup` to take
effect. For an export stress test with 300000 tuples, try
`--verbs-queues 16 --reserve-per-queue 24576 --active-timeout 2
--csv-queue-capacity 24576 --separate-aux --runtime-workers 2 --staged-lookup`.
Keep enough space for roughly 1 GB of CSV per ten seconds at this turnover.

For this backend `host_gap` compares physical RX with completed raw receives.
`buffer_misses` comes from the verbs port, while `netdev_gap` and
`netdev_buffer_misses` describe the bypassed kernel path. No eBPF ring is
involved. Reconciliation requires the final CSV packet total to equal parsed
updates, which cannot exceed completed receives. Background traffic and
unsupported protocols can make the physical, completed and parsed counts
differ. A complete run also requires zero port misses and exact test totals.
=======
* Give `--rx-cpus` one allowed CPU per queue. `--separate-aux` uses the
  remaining CPUs for helpers. Check SMT siblings, cache domains, and
  `--runtime-workers`. `--poll-nice` changes only polling thread priorities.
* Check registered memory before `--verbs-striding 1048576x64`.
  `--reserve-per-queue` sizes initial flow tables. `--staged-lookup`
  needs the corresponding build feature. Use `--reorder-ns` to test
  timestamp ordering. Report late, forced and remaining events.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

### Cross-check packet semantics

With both eBPF objects deployed, compare six flows in a 20-frame trace
across pcap, TC and verbs. The check covers IPv4/IPv6 TCP, UDP and ICMP,
a handshake, repeated data and a reset. All 203 fields must match the
fixture. Offline times are exact. Live timing must be consistent with
the observed endpoints, packet order and inter-arrival statistics.
This cannot verify absolute clock accuracy or uniquely recover every gap.

```bash
python3 -B scripts/ethernet/verify_ingress.py \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --out "$root/semantics"
```

## Optional randomized fixed-frame sender

Copy `scripts/ethernet/{verbs_tx.c,stream_packet.h,empw.h}` to each TX
workdir. Install libibverbs development headers. Build there.

```bash
cc -O3 -march=native -Wall -Wextra -Werror -pthread verbs_tx.c -libverbs -o verbs_tx
<<<<<<< HEAD
```

On the workstation add `--verbs-flows 55535 --size 364 --cpus "$(seq -s, 0 15)"`
to the usual benchmark invocation. TX and RX backends are independent.
Use 1–600000 flows and a fixed frame profile. Leave `--burst 1`. The
sender posts 32 distinct packet selections per work request chain and
paces chains, so label these runs separately from pktgen and its
same-tuple bursts. Each worker uses a reproducible xorshift32 sequence
to choose a tuple with replacement. Payloads are zero-filled. UDP uses
IPv4's optional zero checksum.

Destination ports run from 10000 through 65534. The source IPv4 address
increments from 198.18.0.1 every 55535 tuples. Each run compares SHA-256
digests of ordered per-tuple packet counts from the sender and CSV, summing
multiple final records for a tuple. `complete` now requires `per_flow_match`
for these runs. This detects compensating losses across tuples, but cannot
detect an omission and a duplicate within the same tuple. Sender duration
starts at a common monotonic deadline and includes draining all outstanding
send completions. A completion error aborts the trial.

### Multi-packet transmit

On mlx5 devices with enhanced multi-packet send, try `--verbs-empw` with
`--verbs-flows N` when sender CPUs are scarce. Copy `scripts/ethernet/empw.h`
alongside the two sender files. Build a second binary in the same directory
on each transmitting host.

```bash
cc -O3 -march=native -Wall -Wextra -Werror -pthread -DDARKFLOW_EMPW \
=======
cc -O3 -march=native -Wall -Wextra -Werror -pthread -DRUSTIFLOW_EMPW \
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3
  verbs_tx.c -libverbs -lmlx5 -o verbs_tx_empw
```

Add `--verbs-flows 10000 --size 1518`. Leave burst 1. Up to 32 workers
select 1–1,000,000 tuples with seeded xorshift32. IPv4 starts at 198.18.0.1
port 9 to 198.19.0.1. Ports 10000–65534 cycle before incrementing the
source address. Default UDP uses a zero checksum. Budget sender buffers
per process below 12 GiB and one third of available host and visible
cgroup memory. Allow extra space for threads and provider resources.

For untagged UDP, `--verbs-seed 1234` changes the per-worker sequences.
`--verbs-hot-percent 80` directs about 80% to the first tuple and spreads
the rest uniformly over the others. Rebuild both senders and copy the
matching `calibrate.py`. Check the reported settings and tuple counts.

### Multi-packet transmit

Both modes pace chains of 32 independently selected frames. Ordinary verbs
posts one WQE per frame. `--verbs-empw` posts two enhanced mlx5 requests
with 16 frames each. Check `frames_per_wqe` and compare matched CPU sets.

### Two-way IP traffic on one ingress

`--verbs-profile tcp-pairs` or `mixed-pairs` reverses IP endpoints while
keeping the peer MAC. Mixed pairs use TCP for odd tuples. TCP sends
repeated ACK data, exercising synthetic retransmissions in each direction.

### Variable lengths and advancing TCP sequences

`mixed-streams` cycles IPv4 UDP, IPv4 TCP, IPv6 UDP and IPv6 TCP by tuple.
Each TX worker owns a disjoint range. Use at least one tuple per CPU.
Try `--size caida-b` or `mix-364`. Check directional counts, advancing
sequences, checksums and payload totals.

### TCP connection turnover

`mixed-sessions` adds three handshake and four FIN-exchange packets per
completed TCP session. `--verbs-session-packets` defaults to 1024 and takes
powers of two from 32 to 4096. Compare terminated sessions, handshakes
and incomplete tails. Use the default active timeout. Vary
`--verbs-windows fixed|endpoint|sliding|zero` and
`--verbs-tcp-options none|mss|timestamp`. Stream data requires 79 bytes
or 86 tagged. TCP timestamps raise these minima to 91 and 98. Include
shorter control frames when checking mean length and pacing.

### Changing data in every packet

Rebuild both senders and update the worker scripts before `--verbs-tagged`.
Fixed UDP (64 bytes or larger) tags each packet with its TX worker and
ordinal, followed by zeros. Streams use tuple, direction and ordinal
with deterministic payloads. Control packets have no tag. All tagged data
is checksummed. Compare per-flow payloads and counts after readback.
[Run the independent receiver](../scripts/ethernet/identity_expect.py)
to detect missing or extra identities, duplicates and reordering.

## Concurrent independent links

Repeat `--lane` with TX, RX, sender link-local IPv6 (or `-`), TX CPUs,
pollers and helpers. Use disjoint sets per host. Rate is per link.

```bash
python3 -B scripts/ethernet/parallel.py --sender "$SENDER" --receiver "$RECEIVER" \
  --workdir "$WORKDIR" --size 1518 --rate 100 --seconds 30 --calibration-seconds 5 \
  --verbs-flows 10000 --verbs-empw --verbs-striding 1048576x64 --require-complete \
  --lane "$TX0" "$RX0" "$PRIME0" 0,1 0,1 2 \
  --lane "$TX1" "$RX1" "$PRIME1" 3,4 3,4 5 --out report/benchmarks/pair
```

Two processes keep overlapping tuples separate. Physical RX wire bytes
use the span from earliest sender start through last completion on a
common monotonic clock. Require at least 95% overlap. Check skew, both
lanes and `exact_stage_counts` individually. The controller syncs exports
and directories after shutdown and records file hashes.

### Simultaneous traffic in both directions

Install matching senders and receivers on both hosts. Add `--duplex
--cpus 8,9,10,11 --verbs-flows 10000 --size 1518 --verbs-queues 8` with
disjoint workers on each host. Check `forward/` and `reverse/`. Controller
elapsed time includes SSH overhead. Require 95% overlap and qualify each
direction. This measures two receivers.

## Interpreting a trial

| Field | Check |
| --- | --- |
| `qualified` | Zero generator errors and no delivery shortfalls. Rate, Mpps and mean size within 1%. Counts within 0.1% per physical hop. RX size buckets sum to total and each is within 0.5 percentage points. |
| `delivery_shortfalls` | Deficits below successful sends in available physical and unicast vport counters. Fixed-size tests also require enough octets and target RX size-bin packets. |
| `reconciled` | TC matches equal submissions plus ring drops. Exported packets equal submissions. Direct verbs bypasses the ring. Exports must equal parsed updates and cannot exceed completed receives. |
| `tx_complete` | Verbs only. Demand matches the requested pacing unit. Ordered batch completions, per-worker CPU and packet counts, elapsed time and drain accounting agree. Required for qualification. |
| `coverage` | Finalized test packets divided by successful sends. Review requested, generated, submitted and completed work separately. Ordered completions retire batches. |
| `complete` | Qualified, reconciled, exact test total, no reported buffer misses, ring drops, physical or priority discards. TC requires single-segment events. Verbs TX also checks per-tuple digests and applicable session and length checks. |

TC reports `grouped_skbs` and `extra_segments` across matched events,
including ring drops. A three-segment event adds one group and two extra
segments. Grouping prevents per-packet verification even with matching
payload totals. Missing counters also fail `single_segment_events`.
Use matching receiver scripts, RustiFlow and TC objects.

Read physical, vport, capture, parser and export counts in order. Separate
background traffic. Direct verbs uses the port miss counter. Kernel netdev
counters describe the bypassed path. Report PAUSE and PCIe stalls even
when counts agree. Aggregate counts cannot establish identity.

`test_rows` excludes unrelated flows. Multiple timed expirations are valid.
A second shutdown for the same tuple across any rotation in one domain
increments `duplicate_shutdown_rows` and disqualifies the trial. A forward-only
UDP row with backward packets or a row with no packets fails the direction
check. Keep receiver and controller scripts at the same revision.

* `--wire-samples` records roughly one-second snapshots, including reverse
  traffic. Inspect actual intervals. Reject decreases or ambiguous 32-bit
  miss deltas. Keep evidence of resets and retry in a fresh directory.
* `--latency` samples feature age every 1021 packets per shard in log₂
  microsecond buckets. Check maximum, shutdown work and `--age-bound`
  for direct verbs.
* Test active output with `--active-timeout 4 --seconds 30`. A strict
  whole-second comparison first expires at 5 s. Inspect active rows,
  pre-stop bytes, peak memory and drain time. `--csv-queue-capacity`
  bounds pending rows per encoder. For direct CSV use `--csv-visibility-ms 5`
  to bracket newline visibility between successive hardware-clock size
  samples. Account for `offset_us`. Page-cache visibility precedes durability.
* Exit 2 flags unqualified load and 3 failed reconciliation.
  `--require-complete` also fails incomplete trials (4). Inspect every
  result when several fail. A failed calibration skips live capture.

### Rotation and readback

For either format `--rotate-mib 256` enables [numbered files](configuration.md#file-rotation).
Allow space on both hosts. After capture, the controller archives each lane's
complete series in its trial directory and runs packet checks across members.
Use matching scripts and binaries. Omit `--csv-visibility-ms` and
`--calibrate-only` for rotation.

For rotated files `export_members` lists each name, byte count and SHA-256
in numeric order. `export_sha256` hashes this list as compact JSON with
sorted keys. For a single unrotated file the hash covers its bytes.
Live size samples include the open member. Reject missing or unfinished
files, changed schemas, failed transfers and nonzero exits.

Every member must match the pinned 203-column header in order.
`export_schema_sha256` hashes the comma-joined names without a newline.
`export_rows` counts all rows, including repeated expirations.
CSV readback checks complete lines, width, UTC timestamps, signed integers,
finite doubles and nonempty fields. Single-file CSV runs this check on RX
during finalization. Rotated CSV runs it on the controller after transfer.

Install DuckDB on the controller and add `--export parquet`. Allow space
for both copies and a temporary CSV projection. After verifying the file
hashes the controller checks each member's types and decodes every column
with a 512 MB DuckDB buffer budget. It then projects the packet/session
fields and checks that the row count agrees. Require zero `direction_errors`
for forward and backward counts to reconcile with each row total.
Decoding alone cannot prove feature values or packet identity.
`csv_packets` and `csv_size_samples` apply to either format.
`--parquet-queue-capacity` enables bounded per-shard projection tasks.
Without it workers project inline. Measure compression and close time.

## Reproducing the 200 Gb/s ladder

Print commands locally. Verify the assumed 16 physical cores, SMT IDs
16–31 and cache split before running them. Use matching eMPW, striding
and staged lookup builds. Run one pair at a time.

```bash
python3 scripts/ethernet/ladder.py reference --out report/benchmarks/reference \
  --sender "$SENDER" --receiver "$RECEIVER" --tx "$TX" --rx "$RX" \
  --workdir "$WORKDIR" --binary "$BINARY" --prime "$SENDER_LINK_LOCAL"
```
