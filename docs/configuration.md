# Configuration

## Standard use

<<<<<<< HEAD
| Task | Previous requirement | Recommended command |
| --- | --- | --- |
| Native Linux release with TC | Two release eBPF builds plus a userspace build | `cargo build --release` with the [prerequisites](../README.md#prerequisites) |
| Offline Parquet | Same invocation | `darkflow -f rustiflow pcap capture.pcap` |
| Realtime TC | External classifier files | `darkflow -f rustiflow realtime eth0` with capture privileges |
| CSV with a header | Required an explicit path | `darkflow -f rustiflow -o csv --header pcap capture.pcap` |
| TOML | Required timeout and sweep values | `darkflow -c config.toml pcap capture.pcap` with only a feature set |

Implicit paths protect existing files. Explicit paths still replace files.
Use `-o print`
for stdout. Select a different path for each simultaneous capture.

=======
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3
### User settings

[TOML](../config.toml) replaces [global flags](../README.md#quick-start).
Use underscores under `[config]` and `[output]`. Specify capture inputs
on the CLI. Unknown keys fail. The `performance_mode` alias for
`packet_graph` remains valid. Graphs need realtime file output without debug logging.

* Active and idle timeouts default to 3600 and 120 seconds. Whole seconds
  must exceed the threshold. Sweeps default to 60 seconds. [Cumulative
  snapshots](../README.md#flow-semantics) need a positive interval below the active timeout.
* Positive worker counts are capped by available CPUs. Defaults are five
  for pcap, twelve for replay and up to twelve per live domain.
  [Independent domains](profiling/verbs.md#independent-domains) split one total budget.
* Use a distinct [output](../README.md#output) per process. Explicit paths
  can overwrite files. Use `drop_contaminant_features = true` to omit identifiers.

### File rotation

`--rotate-mib 256` or `rotate_mib = 256` under `[output]` starts a numbered
series such as `flows.000001.parquet`, `flows.000002.parquet`. Extensionless
paths get a numeric suffix. Use a fresh base name on a filesystem supporting
hard links. Existing members or `.partial` files block startup. The base path
is untouched. Rotation is off by default and unavailable for stdout.

Each file repeats the requested CSV header or Parquet schema. The positive
MiB target is checked after a complete text chunk or row group, before the
Parquet footer. RustiFlow syncs and closes each file before publishing its
numbered name. A failed run can leave complete members and a `.partial` file.
Check exit status and readback. Directory changes are not synced.

### Build and state

<<<<<<< HEAD
Only the DarkFlow exporter uses the compact representations. See the
[layout comparison](engineering-notes.md#2026-12-18-default-darkflow-state-layout)
and [matched experiments](profiling/experiments.md#results).

| Cargo feature | Decision and evidence |
| --- | --- |
| `compact-biflow` | Default. At 100k mixed sessions the two historical passes finalized 913,626,528 of 913,626,528 packets. Scalar finalized 73% and forward 52%. |
| `deferred-biflow` | Opt-in two-way layout for high cardinality. The build stores original endpoints separately for all exporters. DarkFlow also defers up to 15 measurements per tuple. See [folding and latency](profiling/experiments.md#deferred-measurements). |
| `dense-biflow` | Opt-in alternative that implies `deferred-biflow`. Keeps up to eight pending observations. Stores the full basic flow with the summaries and changes the staged entry layout for all flow types. See [dense state](profiling/experiments.md#dense-bidirectional-state). |
| `sparse-biflow` | Implies `dense-biflow`. Allocate the ordinary bounded sequence [history](profiling/experiments.md#sparse-tcp-history) on demand without expanding other features. |
| `variable-biflow` | Implies `sparse-biflow`. Keep dense timing when [TCP windows or headers change](profiling/experiments.md#variable-tcp-windows-and-headers). Allocates additional window or length statistics on demand. |
| `gpu-fold` | Optional CUDA worker for DarkFlow. Implies `deferred-biflow` and also supports `dense-biflow`. The library loads only on explicit [runtime activation](profiling/experiments.md#gpu-fold-worker). |
| `compact-flow` | Advanced specialization for sustained one-way UDP. Select with `--no-default-features --features compact-flow`. At 300k tuples the historical default-timeout trial favored forward 100% to 98.08%. Biflow implies this feature, so enabling both selects biflow. |
| Neither compact feature | Scalar comparison build only. General measurements remain necessary for expansion, snapshots and export. Keep the independent comparison until both fast paths have equivalent workload coverage. |
| `verbs-ingress` | Optional Linux hardware dependency. Requires libibverbs and mlx5. Compiling it never changes the default capture hook. |
| `staged-flow-lookup` | Advanced. Compiles a different hash table. Linux x86-64 prefetch needs the runtime opt-in. Improved larger tables and one-worker pcap but lost at 4096 flows on nuccore (52.73 vs 60.27 Mpps). |
| `experiment-deadline-index` | Benchmark only. Faster mostly-live sweeps at one second (3.02 vs 2.10 Mpps), 4.6% slower at 60 seconds. Keep normal sweeps. |
| `io-uring-prefetch` | Advanced Linux x86-64/AArch64 storage option. Cold reads improved, AMD CPU cost rose from 199 to 260 ns/packet. For regular files of at least 256 MiB use 16 hints of 512 KiB. Failures log a warning and continue ordered reads. |
| `profiling` | Development only. Linux pprof sampler and flamegraphs justify an optional dependency. The profiling Cargo profile retains symbols. |
| eBPF `xdp-experiment` | Development only. One object provides single TC and passive XDP. The duplicate `dual-stack` target was removed. XDP lost on unpaced veth and physical RSS behavior is device-specific. |

Cargo features are additive. Enabling `compact-flow` alone leaves the
default two-way layout in effect. See [compact state transitions](profiling/experiments.md#compact-flow-state)
for expansion rules and the [BlueField comparison](engineering-notes.md#2026-12-18-default-darkflow-state-layout)
for measured tradeoffs.

On the tested x86-64 build, forward, two-way and general values occupied
200, 432 and 1320 bytes respectively. At 300k entries that costs about
57, 124 and 378 MiB before keys, table slack and allocations. An inline enum
would reserve the largest variant for every flow.

### Runtime inventory

All names below have the prefix `DARKFLOW_` unless shown in full.
=======
See [Linux capture](../README.md#realtime-capture) for hooks and privileges.
Use [direct steering](profiling/verbs.md) only on isolated ports. It diverts
traffic away from the kernel.

Cargo features add to [compact-biflow](profiling/experiments.md#compact-flow-state).
Use `--no-default-features` for scalar state. Add `--features compact-flow`
to that command for one-way UDP.

### Runtime inventory

Prefix each variable with `RUSTIFLOW_`.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

| Setting | Default or use |
| --- | --- |
<<<<<<< HEAD
| `EBPF_DIR` | Advanced deployment override. Search only this directory if set. Otherwise prefer embedded standard objects, then installed and development files for external builds. Non-Linux builds use offline processing and realtime stubs. |
| `EXPERIMENT_INGRESS` | Unset means split TC. Benchmark `single-tc`, `xdp-driver` or `xdp-skb` on ingress only. **Only select `verbs` on a dedicated, isolated mlx5 port. It diverts traffic away from the kernel.** Requires the feature and `--ingress-only`, without graph or promiscuity. Invalid or unavailable selections fail. |
| `EXPERIMENT_SINGLE_TC` | Removed. Replace with `EXPERIMENT_INGRESS=single-tc` and the shared experimental object. |
| `EXPERIMENT_RING_DRAIN_BUDGET`, `EXPERIMENT_SOURCE_REACTORS` | Removed. The 256-record/250 µs slices raised paced CPU cost without a clear latency win. Dedicated runtimes reduced delivery in every measured layout. Drain to empty on the shared runtime, detach and drain again on shutdown. Old variables have no effect. |
| `EXPERIMENT_RECYCLE_SHARD_BATCHES`, `EXPERIMENT_SIMD_FLOW_KEYS` | Select automatically. Keep 0/1 controls for A/B tests. Recycle for live and Basic/DarkFlow replay (3.4–3.6% fewer cycles per paced live frame). AVX2 keys benefit Basic replay on capable CPUs. Staging takes precedence. |
| `GPU_SLOTS`, `GPU_LIBRARY` | With `gpu-fold` and the DarkFlow exporter, absent or zero slots keep processing on CPU. For 1 through 1,048,576 slots, provide the absolute path to the matching trusted shared library. Invalid settings or initialization failures stop before output creation. |
| `EXPERIMENT_STAGED_FLOW_LOOKUP` | Advanced, set to 1 with the matching build. Ignored without Linux x86-64 and the feature. Retain direct lookup for short batches and unsupported builds. |
| `EXPERIMENT_SHARD_BY_RING` | Benchmark only. Weighted routing helps some symmetric distributions but restricts workers for a hot ring. Default to all workers. |
| `EXPERIMENT_RING_BYTES` | Advanced memory budget per IPv4 and IPv6 ring plus explicit total cap. Keep validated object sizes by default. Smaller rings reduce burst tolerance and a host memory total cannot predict stalls. |
| `REALTIME_SHARD_BATCH_SIZE`, `REALTIME_SHARD_QUEUE_CAPACITY`, `REALTIME_SOURCE_DISPATCH_QUEUE_CAPACITY` | Advanced. 512 packets, 512 batches and 1024 batches respectively. Queues absorb bursts but can increase memory and age. Invalid nonpositive or unparsable values fall back with warnings. |
| `VERBS_RESERVE_PER_QUEUE` | Advanced. Reserve 4096 entries per queue by default. An expected tuple count is useful only when known, and over-reservation multiplies across pollers. |
| `VERBS_STRIDING`, `VERBS_REORDER_NS` | Advanced. Ordinary buffers follow interface MTU, rounded up with header space. [Striding](profiling/verbs.md#multi-packet-receive-queues) depends on NIC support and locked memory. Up to 2,097,152 strides of 64 bytes or 1,048,576 of 256 bytes per queue. Completion order avoids buffering by default. Explicit reordering adds delay. Workers pin to distinct allowed CPUs and restore affinity. |
| `TEXT_QUEUE_CAPACITY`, `PARQUET_QUEUE_CAPACITY` | Advanced. 256 rows per text encoder, direct Parquet projection unless a queue is requested. Larger queues defer backpressure and multiply memory per worker. Preserve validation before truncation. |
| `REALTIME_STATS`, `PROFILE_EXPORT_BREAKDOWN`, `PROFILE_RESOURCE_SUMMARY`, `PROFILE_FLAMEGRAPH`, `PROFILE_FREQUENCY_HZ` | Development only. Use `REALTIME_STATS=1` for full event instrumentation, `latency` for sampling or `bounded` for verbs age bounds. Encoder timing, resource summaries and sampling perturb results. Keep instrumentation opt-in. |
| External controls | `RUST_LOG` controls diagnostics. `TOKIO_WORKER_THREADS` and OS affinity are advanced runtime controls. `CARGO_TARGET_DIR` affects development lookup. `DARKFLOW_REALTIME_ARGS` belongs to systemd. `DARKFLOW_TARGET_CPU`, `DARKFLOW_COMMIT`, `DARKFLOW_BUNDLE` and `SOURCE_DATE_EPOCH` belong to packaging. |

Keep harness controls in the [profiling scripts](profiling/README.md).
`PROFILE_BIN`, `PROFILE_FORMAT` and `PROFILE_CAPTURE_CPUS` select the test
binary, exporter and affinity. `PGO_FEATURES` controls training builds.
`PROBE_COUNTS` requires the accounting patch. The XDP harness owns
`XDP_EBPF_DIR`, `XDP_PPS`, `XDP_PPS_MULTI`, `XDP_PROFILE_INDEX`,
`XDP_RAW_CHECKER` and `XDP_RUN_DIR`. The Tier 2 controller sets `TX_SYNC`
for the sender, whose eMPW build uses the `DARKFLOW_EMPW` C macro.
None of these are application settings.

The build tools provide `cargo xtask run`, `ebpf-ipv4`, `ebpf-ipv6`, `dist` and
`install`. Reserve separate object builds, target CPU selection and PGO for
developers and package maintainers. Use the standard release for deployment
unless a measured target warrants a specific CPU baseline.

Keep the ordered 1 MiB offline reader, 512-packet batches, bounded queues
and shared sweep barriers. Text encoding batches 64 flows into roughly
64 KiB chunks. Parquet starts at 512 rows and grows to 4096. These are
implementation choices. Exposing them as flags would couple users to the
writer and reader internals.

## Sizing event rings

On Linux, the standard objects allocate eight 64 MiB rings per family per
capture direction. That is 1 GiB for ingress or 2 GiB for both hooks. Explicit
sizes must be powers of two of at least one host page. DarkFlow checks the
total against the supplied cap before loading a classifier. The cap covers
event-ring data only. Map metadata, flow tables and export need additional
memory. Smaller rings can drop packets during reader stalls.

For example, the following command calculates a setting on the capture host
for a 120 ms stall. Supply peak packets/s in the busiest **software ring of
each family**. For two-hook capture, use the higher peak across the two hooks
for each family and omit `--ingress-only`.
=======
| `EBPF_DIR` | Exclusive object directory if supplied. Otherwise embedded objects first. |
| `EXPERIMENT_INGRESS` | Split TC unless selecting an [experimental backend](profiling/experiments.md#building-the-experimental-ebpf-objects) or verbs. |
| `REALTIME_SHARD_BATCH_SIZE` | 512 packets |
| `REALTIME_SHARD_QUEUE_CAPACITY`, `REALTIME_SOURCE_DISPATCH_QUEUE_CAPACITY` | 512 and 1024 batches respectively |
| `TEXT_QUEUE_CAPACITY`, `PARQUET_QUEUE_CAPACITY` | 256 rows per text encoder, direct Parquet projection unless configured |
| `REALTIME_STATS` | `1` for full instrumentation, `latency` for sampling, `bounded` for [verbs bounds](profiling/verbs.md#feature-age-bounds) |
| `PROFILE_EXPORT_BREAKDOWN`, `PROFILE_RESOURCE_SUMMARY` | Set to 1 for [profiling](profiling/README.md). Measure overhead separately. |

## Sizing event rings

Eight 64 MiB rings per family per hook require 1 GiB for ingress or
2 GiB for both. Supply peak packets/s on each family's busiest software
ring across enabled hooks. Omit `--ingress-only` for both.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

```bash
python3 docs/profiling/size_event_rings.py --ingress-only --cap-mib 65 \
  --stall-ms 120 --ipv4-hot-pps 1350000 --ipv6-hot-pps 10000
```

<<<<<<< HEAD
Set `DARKFLOW_EXPERIMENT_RING_BYTES` to the printed value for the capture.
The calculator reports an error if the requested burst exceeds the budget.
=======
Set `RUSTIFLOW_EXPERIMENT_RING_BYTES` to the resulting IPv4 size, IPv6 size
and total cap in bytes. Ring sizes must be powers of two of at least one
host page. Budget separately for metadata, flows and export. Smaller rings
may drop events during stalls.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3
