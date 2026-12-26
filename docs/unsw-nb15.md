# UNSW-NB15 feature extraction

```bash
<<<<<<< HEAD
darkflow -f unsw-nb15 -o csv --header --export-path unsw.csv pcap trace.pcap
darkflow -f unsw-nb15 --export-path unsw.parquet pcap trace.pcapng
sudo darkflow -f unsw-nb15 --export-path live.parquet realtime eth0
=======
rustiflow -f unsw-nb15 -o csv --header --export-path unsw.csv pcap trace.pcap
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3
```

The 47 fields follow the [full dataset dictionary](https://research.unsw.edu.au/projects/unsw-nb15-dataset).
Join `attack_cat` and `Label` separately. Segmentation, ordering, timeout
and service inference affect compatibility with published rows.
`--drop-contaminant-features` removes addresses, ports, initial TCP sequences
and absolute timestamps. Derived service and connection counts remain.

## Definitions used by DarkFlow

<<<<<<< HEAD
| Fields | DarkFlow definition |
| --- | --- |
| `srcip`, `sport`, `dstip`, `dsport`, `proto` | Source and destination follow the first observed packet. Protocol is a name. Capture supports IPv4/IPv6 TCP, UDP, and ICMP. ICMP ports are zero. |
| `state` | Argus-style codes inferred from DarkFlow observations. TCP uses `REQ` for a lone SYN, `ACC` for an observed SYN-ACK awaiting the ACK, `CON` for a completed handshake or midstream bidirectional traffic, `INT` for other one-way traffic, `CLO` for observed FINs without a completed close, `FIN` for completed bidirectional teardown, and `RST` for a reset. UDP uses `CON` or `INT` based on whether both directions were observed. ICMP uses the first observed message type for `ECO`, `ECR`, `URN`, and `TXD`. Unmapped states use `-`. |
| `dur`, `Stime`, `Ltime` | Duration in seconds and first/last packet times in whole Unix seconds. Connection ordering uses the underlying microsecond timestamps. |
| `sbytes`, `dbytes`, `Spkts`, `Dpkts`, `smeansz`, `dmeansz` | Directional sums of IP lengths, packet counts, and integer mean IP packet sizes. Lengths exclude link-layer framing. |
| `sttl`, `dttl`, `swin`, `dwin`, `stcpb`, `dtcpb` | TTL or IPv6 hop limit, raw TCP window, and TCP sequence number from the first observed packet in each direction. Absent directions and inapplicable TCP fields use zero. |
| `sloss`, `dloss` | DarkFlow's directional TCP retransmission counts. Packets missing from the capture cannot be counted directly. UDP and ICMP use zero. |
| `service` | Transport and known service ports, preferring the destination port and falling back to the source port. Unknown services use `-`. |
| `Sload`, `Dload` | Directional bits per second over the flow duration, using total bytes minus one mean packet size. A zero duration produces zero. |
| `Sjit`, `Djit`, `Sintpkt`, `Dintpkt` | Population standard deviation and mean of directional inter-packet times in milliseconds. |
| `tcprtt`, `synack`, `ackdat` | Sum of SYN-to-SYN-ACK and SYN-ACK-to-ACK intervals, and the two component intervals, in seconds. Intervals require matching acknowledgment numbers. Unobserved intervals use zero. |
| `is_sm_ips_ports`, `ct_state_ttl` | Equality of both endpoints and thesis algorithm 3.3's state/TTL mapping, respectively. The mapping uses the thesis's capture-specific TTL values with the states above. |
| `trans_depth`, `res_bdy_len`, `ct_flw_http_mthd` | Count of parsed HTTP/1.x requests, total observed uncompressed response body bytes, and count of request methods. Fixed-length, chunked, and close-delimited bodies are supported. These are per-flow aggregates. |
| `is_ftp_login`, `ct_ftp_cmd` | Presence of FTP `USER` and `PASS` commands with arguments, and the count of observed client command lines. The presence indicator follows the thesis's credentials-present rule. It does not verify server acceptance. |
| `ct_srv_src`, `ct_srv_dst`, `ct_dst_ltm`, `ct_src_ltm`, `ct_src_dport_ltm`, `ct_dst_sport_ltm`, `ct_dst_src_ltm` | Count of matching service/source, service/destination, destination, source, source/destination port, destination/source port, and source/destination pairs, respectively. See the window definition below. |

Packet direction, segmentation, timeouts, service inference, and application
aggregation can produce values that differ from the published CSVs. This
profile has been tested with deterministic captures and has not been matched
row-for-row against the original dataset.
=======
* The first observed packet sets orientation. Each direction uses its first
  TTL or hop limit, TCP window and sequence. Missing values use zero.
  Service lookup tries destination then source. State follows observed
  handshake, traffic directions and teardown. `ct_state_ttl` uses
  [thesis algorithm 3.3](https://www.researchgate.net/publication/328784548_Designing_an_online_and_reliable_statistical_anomaly_detection_framework_for_dealing_with_large_high-speed_network_traffic).
* Bytes count IP lengths. Directional load is
  `8 × (bytes − integer mean size) / duration`, or zero at zero duration.
  Loss counts observed TCP retransmissions.
* Start and end use whole Unix seconds. Duration and matched handshake
  intervals use seconds. Directional interarrival means and population
  standard deviations use milliseconds.
>>>>>>> 21aaf205ad5ec13808ddfa8239d1ec06a83506d3

### Application metadata

Offline plaintext HTTP/1.x on ports 80, 8000 and 8080 counts requests,
methods and uncompressed response body bytes. FTP on port 21 counts
commands and detects supplied USER/PASS arguments without checking acceptance.
Output omits payloads and arguments. Limits are 16 KiB per packet, 8 KiB
per header or line and 128 unmatched requests. Gaps, unsupported framing,
compression or header-only realtime capture can make values unavailable
(`-1`). Zero means observed zero or inapplicable.

### Connection windows

Offline rows count themselves and up to 99 following completed connections
across workers, sorted by end time, start time and directional five-tuple.
Timestamps retain microseconds for ordering. Buffering grows with timeout
and flow rate. If a row predates the published watermark, reorder the capture
by timestamp and rerun. Realtime and replay count up to 99 preceding
connections in export order. Snapshots never enter other rows' windows.
