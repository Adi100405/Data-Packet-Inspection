# DPI Engine — Pure-Python Deep Packet Inspection

A dependency-free Deep Packet Inspection engine that reads a PCAP capture, parses
Ethernet/IPv4/TCP/UDP, classifies flows from TLS SNI, HTTP `Host`, and DNS
`QNAME`, applies blocking rules, and writes the forwarded packets to a new
capture — with both a strict single-threaded engine and a concurrent
Load Balancer → Fast Path pipeline.

Everything below is implemented with the Python standard library only
(`struct`, `socket`, `threading`, `queue`, `ipaddress`, `zlib`, `argparse`,
`json`). No Scapy, no dpkt, no external runtime dependencies.

## Highlights

- **Byte-level protocol parsing** — Ethernet II + 802.1Q VLAN, IPv4 with
  variable IHL/options, TCP flags and data offset, UDP, payload trimming,
  truncated-frame safety.
- **Layer 7 inspection without reassembly** — TLS ClientHello SNI extraction,
  HTTP/1.x `Host` parsing, DNS `QNAME` parsing, and 20+ application
  classifications (YouTube, Netflix, GitHub, Zoom, WhatsApp, Spotify, …).
- **Stateful bidirectional flows** — canonical 5-tuple keys, initiator
  orientation, per-direction packet/byte counters, TCP handshake tracking,
  flow-level blocking.
- **Two execution engines, identical results** — a strictly ordered
  single-threaded engine and a `reader → N load balancers → N×K fast paths →
  writer` pipeline with deterministic flow affinity.
- **Bounded, cancellation-aware concurrency** — every queue hand-off has a
  wall-clock budget; the first worker failure cancels the pipeline and the
  original exception is re-raised after cleanup.
- **Rule engine and reporting** — IP/CIDR, application, and domain-substring
  rules from CLI flags or JSON, plus a terminal report and a structured JSON
  report.

## Architecture

```
 capture.pcap
      |
      v
 +----------------+     raw records, streamed
 |  PcapReader    |-------------------------------------+
 +----------------+                                     |
                                                        v
                                              +---------------------+
                                              |    PacketParser     |
                                              |  ETH / VLAN / IPv4  |
                                              |  TCP / UDP / flags  |
                                              +----------+----------+
                                                         | ParsedPacket
                                                         v
                                              +---------------------+
                                              |  routing_hash()     |
                                              | CRC32(canonical 5T) |
                                              +----------+----------+
                                                         |
              +------------------------------------------+-----------------------------------+
              |                                                                              |
              v                                                                              v
   +---------------------+                                              +-----------------------------+
   | SingleThreadedEngine|                                              | MultiThreadedEngine         |
   | parse + inspect +   |                                              |                             |
   | write in capture    |                                              |  LB0      LB1      LBn      |
   | order               |                                              |   |        |        |      |
   +---------------------+                                              |   v        v        v      |
                                                                        |  FP00..k  FP10..k  FPn0..k  |
                                                                        |  (one flow always maps to    |
                                                                        |   exactly one fast path)     |
                                                                        +--------------+--------------+
                                                                                       |
                                                                                       v
                                                                              +------------------+
                                                                              | OutputWriter     |
                                                                              | (single PCAP)    |
                                                                              +------------------+
```

Each fast path owns its own `FlowTable`, so a flow is inspected by exactly one
worker and never needs cross-thread locking. The output writer preserves the
completion order of forwarded packets in multi-threaded mode; the
single-threaded engine preserves the original global capture order.

## Project layout

```
src/dpi_engine/
    models.py       data models, enums, canonical 5-tuple hashing
    pcap.py         endianness-aware PCAP reader/writer
    parser.py       Ethernet / VLAN / IPv4 / TCP / UDP parser
    inspector.py    TLS SNI, HTTP Host, DNS QNAME, app classifier
    flow_table.py   bidirectional flow state + per-packet DPI logic
    rules.py        IP/CIDR, app, and domain rules (+ JSON loader)
    processing.py   shared accounting, routing hash, aggregate stats
    queues.py       bounded queue graph, stages, stall errors
    workers.py      load balancer / fast path / output writer workers
    runtime.py      worker run state and thread lifecycle
    pipeline.py     SingleThreadedEngine and MultiThreadedEngine
    report.py       terminal report and JSON report
    cli.py          `dpi-engine` entrypoint
scripts/
    generate_test_pcap.py   deterministic multi-app capture generator
    benchmark.py            single vs multi-threaded throughput comparison
tests/                      93 tests (parser, PCAP, flows, rules, engines,
                            failure/shutdown contracts, reports, CLI, scripts)
```

## Quick start

```powershell
# Windows PowerShell
python -m venv .venv
.venv\Scripts\activate
pip install -e ".[dev]"
pytest
```

```bash
# Linux / macOS
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Generate a demo capture and inspect it:

```powershell
python scripts\generate_test_pcap.py demo.pcap --flow-repeat 2
dpi-engine demo.pcap forwarded.pcap --block-app YouTube --block-domain netflix --report report.json
```

`python -m dpi_engine ...` is equivalent to the `dpi-engine` console script.

## CLI reference

```
dpi-engine INPUT_PCAP OUTPUT_PCAP [options]
```

| Flag | Meaning |
|---|---|
| `--block-ip IP` | Block an IPv4 address or CIDR (repeatable) |
| `--block-app APP` | Block an application such as `YouTube`, `Netflix`, or `Zoom` (repeatable) |
| `--block-domain TEXT` | Block a case-insensitive domain substring (repeatable) |
| `--rules FILE.json` | Load `blocked_ips`, `blocked_apps`, `blocked_domains` |
| `--single` | Use the strict single-threaded engine |
| `--lbs N` | Load balancer count (default 2) |
| `--fps N` | Fast paths per load balancer (default 2) |
| `--report FILE.json` | Write the structured JSON report |
| `--quiet`, `-q` | Suppress terminal output (the JSON report is still written) |

CLI flags are merged on top of a rules file, and the process exits with
`0` on success, `1` on a runtime failure, and `2` on a usage/configuration
error (missing capture, invalid rule, non-positive worker count, or identical
input/output paths).

### Rules file example

```json
{
  "blocked_ips": ["203.0.113.0/24", "198.51.100.7"],
  "blocked_apps": ["TikTok", "Netflix"],
  "blocked_domains": ["facebook", "instagram"]
}
```

```powershell
dpi-engine capture.pcap clean.pcap --rules rules.json --block-app Zoom
```

## Report output

```
==============================================================
 DPI ENGINE REPORT
==============================================================
  Mode: multi-threaded (2 LBs x 2 FPs)
  Elapsed: 2.9 ms
  Throughput: 4,521.0 packets/sec

Active Rules
------------
  Blocked App: YouTube
  Blocked Domain: example.com

Traffic Summary
---------------
  Total packets: 13
  Total bytes: 863
  TCP packets: 10
  UDP packets: 1
  Other packets: 2
  Malformed packets: 1
  Forwarded: 10
  Dropped: 3
  Flows: 4 (2 blocked)

Thread Statistics
-----------------
  LB 0: 9 dispatched
  LB 1: 4 dispatched
  FP 0: 5 processed
  FP 1: 4 processed
  FP 2: 2 processed
  FP 3: 2 processed

Application Breakdown
---------------------
  Discord            ########                         25.0%  (1 flow)
  GitHub             ########                         25.0%  (1 flow)
  HTTP (BLOCKED)     ########                         25.0%  (1 flow)
  YouTube (BLOCKED)  ########                         25.0%  (1 flow)

Detected Domains
----------------
  discord.com     -> Discord
  example.com     -> HTTP
  github.com      -> GitHub
  www.youtube.com -> YouTube
```

The JSON report (`--report`) carries the same data in a machine-readable
shape:

```json
{
  "metadata": {
    "mode": "multi-threaded",
    "duration_ms": 2.9,
    "packets_per_sec": 4521.0,
    "lbs": 2,
    "fps": 2,
    "total_fast_paths": 4,
    "active_rules": ["Blocked App: YouTube", "Blocked Domain: example.com"]
  },
  "summary": {
    "total_packets": 13,
    "total_bytes": 863,
    "tcp_packets": 10,
    "udp_packets": 1,
    "other_packets": 2,
    "malformed_packets": 1,
    "forwarded_packets": 10,
    "dropped_packets": 3,
    "total_flows": 4,
    "blocked_flows": 2
  },
  "thread_stats": {"lb_dispatched": {"0": 9, "1": 4}, "fp_processed": {"0": 5, "1": 4, "2": 2, "3": 2}},
  "app_breakdown": {"YouTube": {"flows": 1, "blocked_flows": 1}},
  "detected_domains": {"www.youtube.com": "YouTube"},
  "flows": [
    {
      "src_ip": "192.168.1.10", "src_port": 40000,
      "dst_ip": "142.250.185.206", "dst_port": 443,
      "protocol": "TCP", "app": "YouTube", "domain": "www.youtube.com",
      "state": "BLOCKED", "action": "DROP",
      "packets_out": 3, "packets_in": 2,
      "bytes_out": 260, "bytes_in": 120,
      "duration_ms": 0.04, "block_reason": "app:YouTube"
    }
  ]
}
```

## Design notes

**Binary parsing without third-party libraries.** PCAP headers are decoded with
explicit endianness (both microsecond and nanosecond magic numbers are
accepted), malformed/truncated frames raise precise `ValueError`s from the
reader and are counted safely by the parser. VLAN tags, IPv4 options, TCP data
offsets, and Ethernet padding are handled explicitly.

**Flow affinity is deterministic.** `routing_hash()` uses CRC32 over the
canonical 5-tuple, exactly like the flow table key, so every packet of a flow is
routed to the same load balancer and fast path regardless of capture order.

**Failure semantics are explicit.** Queue capacity must be positive. Every put
and drain is bounded by `stall_timeout`: a stage that stops making progress
raises `PipelineStalled` naming the stage instead of hanging or silently
dropping packets. On any worker failure the shared cancel event unblocks all
producers and consumers, threads are joined, and the original exception is
re-raised — with a note naming any worker that missed the 5-second teardown
deadline.

**The CLI will not truncate its own input.** `PcapWriter` opens the output path
with `"wb"`, so the CLI rejects identical input/output paths before starting the
engine.

## Benchmarks

Measured on an Intel Core i7-8550U (4 cores / 8 threads), 16 GB RAM,
Windows, CPython 3.13.14. Capture: 17,800 packets / 1,289,200 bytes
(3,600 flows), 5 timed runs after a warm-up, empty rule set. Timing uses each
engine's `elapsed_sec` (packet processing only).

| Engine | Workers | Mean time | Throughput | Mbit/s |
|---|---:|---:|---:|---:|
| Single-threaded | 1 | 1,103.8 ms | 16,126 packets/sec | 9.3 |
| Multi-threaded LB → FP | 2 × 2 | 2,423.4 ms | 7,345 packets/sec | 4.3 |
| Multi-threaded LB → FP | 4 × 4 | 2,780.0 ms | 6,403 packets/sec | 3.7 |

Reproduce with:

```powershell
python scripts\generate_test_pcap.py bench.pcap --flow-repeat 200
python scripts\benchmark.py bench.pcap --repeats 5 --lbs 2 --fps 2
```

The multi-threaded pipeline is **slower in CPython**, and the numbers say so
honestly: parsing, classification, and hashing are CPU-bound Python bytecode,
so the GIL serializes the work while queue puts, thread wakes, and context
switches add overhead. The pipeline is still the point of the project — it
demonstrates deterministic flow sharding, bounded backpressure, and
all-or-nothing failure handling that would scale on a runtime without a GIL.
`--single` is the throughput path for CPython; `--lbs/--fps` is the
architecture path.

## Testing

```powershell
.venv\Scripts\python -m pytest -v
```

93 tests, all passing (about 10 seconds including the subprocess script tests):

- PCAP round-trip (little/big endian, nanosecond magic, truncation errors)
- Ethernet/VLAN/IPv4/TCP/UDP parsing and malformed-frame safety
- TLS SNI, HTTP Host, DNS QNAME extraction and app classification
- Bidirectional flow canonicalization, counters, and TCP handshake tracking
- Rule manager (IP/CIDR, app, domain, JSON + CLI merge)
- Engine parity: identical counters, flow state, app breakdown, and forwarded
  packet multisets, with strict capture order in `--single` mode
- Queue capacity, stall detection, worker failure propagation, shutdown
- Terminal/JSON report schema and CLI exit codes
- Script generator determinism, end-to-end CLI filtering, and benchmark output

## Limitations / roadmap

- IPv4 only (no IPv6 parsing yet); Ethernet link type only.
- No TCP stream reassembly: an SNI or `Host` split across TCP segments may be
  missed where a full reassembly engine would find it.
- Offline PCAP input/output; live interface capture is not implemented.
- TLS metadata only (SNI), no decryption or certificate parsing.
- Benchmarks are single-machine CPython numbers; a multiprocessing backend
  would remove the GIL ceiling while keeping the same worker contracts.
