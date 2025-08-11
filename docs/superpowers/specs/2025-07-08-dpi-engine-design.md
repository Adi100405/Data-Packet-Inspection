# Python DPI Engine Design Specification

**Date:** 2025-07-08
**Status:** Approved
**Reference:** [perryvegehan/Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer)

## 1. Intent & Purpose

Build a pure-Python Deep Packet Inspection (DPI) engine inspired by `perryvegehan/Packet_analyzer`, engineered as a resume-grade software project. The goal is to demonstrate low-level binary network protocol parsing, stateful bidirectional flow tracking, concurrent pipeline architecture, and clean Python software engineering without relying on third-party packet libraries (`scapy`, `dpkt`, `pyshark`).

## 2. Goals, Non-Goals & Anti-Goals

### Goals
- **Zero External Runtime Dependencies:** Implement all PCAP I/O, binary header parsing, protocol inspection, concurrency, rule matching, CLI, and reporting using only the Python 3.13+ standard library (`struct`, `socket`, `threading`, `queue`, `dataclasses`, `enum`, `ipaddress`, `argparse`, `json`, `pathlib`, `zlib`, `time`).
- **PCAP File Processing:** Read standard PCAP captures (little-endian `0xa1b2c3d4`, big-endian `0xd4c3b2a1`, and nanosecond variants `0xa1b23c4d` / `0x4d3cb2a1` for Ethernet link type `1`) and write filtered packets to an output `.pcap` preserving original global header format, timestamps, and raw packet bytes.
- **Layer 2–4 Binary Parsing:** Parse Ethernet II headers (14 bytes, plus optional single 802.1Q VLAN `0x8100` tag), IPv4 headers (variable IHL `>= 20` bytes), TCP headers (variable data offset `>= 20` bytes and TCP control flags), and UDP headers (8 bytes).
- **Layer 7 Inspection & Classification:**
  - Extract TLS Client Hello SNI hostnames (`0x16` Handshake, `0x01` Client Hello, extension `0x0000`).
  - Extract HTTP/1.x `Host` headers from request methods (`GET`, `POST`, `PUT`, `DELETE`, `HEAD`, `OPTIONS`, `PATCH`, `CONNECT`).
  - **DNS Query Inspection:** Extract `QNAME` hostnames from UDP port 53 DNS standard queries (`QR=0`, `QDCOUNT >= 1`) with bounds-safe label/pointer parsing.
  - Map extracted domains and transport metadata to `AppType` categories (YouTube, Google, Facebook, Instagram, Twitter, Netflix, Amazon, Microsoft, Apple, WhatsApp, Telegram, TikTok, Spotify, Zoom, Discord, GitHub, Cloudflare, plus generic `DNS`, `HTTP`, `HTTPS`, `TLS`, `QUIC`, `UNKNOWN`).
- **True Bidirectional Flow Tracking:** Canonicalize 5-tuples so both directions of a conversation (`A:p1 <-> B:p2`) share a single `Connection` entry tracking `packets_in`, `packets_out`, `bytes_in`, `bytes_out`, timestamps, TCP handshake flags (`syn_seen`, `syn_ack_seen`, `fin_seen`, `rst_seen`), `app_type`, `sni`/`domain`, `state`, and `action`.
- **Rule Engine & Reporting:** Support blocking by IPv4 address or CIDR, `AppType`, and domain substring/suffix via CLI flags (`--block-ip`, `--block-app`, `--block-domain`) and JSON config (`--rules rules.json`). Produce both a terminal summary report (traffic counts, thread stats, app breakdown bar chart, detected domains) and an optional JSON report (`--report report.json`).
- **Dual Execution Modes & Benchmarks:** Provide both a threaded Load Balancer → Fast Path pipeline (default) and a `--single` single-threaded streaming mode sharing the same parsing/flow/rule core, plus a test PCAP generator and benchmark script.
- **Automated Test Suite:** Cover all components with `pytest` unit and end-to-end tests (`dev` optional dependency in `pyproject.toml`, run in a local `.venv`).

### Non-Goals
- Live NIC packet capture (avoids OS-specific admin/Npcap/libpcap requirements on Windows).
- IPv6 header parsing (non-IPv4 Ethernet frames such as IPv6 or ARP are counted under `other_packets` and forwarded unmodified).
- Multi-packet TCP stream reassembly for split TLS Client Hello records (inspects single-packet payloads, matching the reference architecture).
- Decrypting TLS 1.3 Encrypted Client Hello (ECH) or QUIC Initial AEAD packets (UDP/443 traffic is classified as `QUIC` unless overridden by rules).
- Web dashboard or persistent background daemon.

### Anti-Goals
- Wrapping `scapy` or similar packet-parsing libraries (defeats demonstrating binary protocol mastery).
- Silently crashing on truncated or malformed packets (malformed L2–L4 packets are counted/handled safely without terminating the pipeline).
- Unbounded worker queues or non-deterministic thread-shutdown hangs.

## 3. Approaches Considered

1. **Single-Threaded Streaming Engine**
   - Reads PCAP packet-by-packet as a generator, parses, updates one flow table, evaluates rules, and writes forwarded packets.
   - *Trade-off:* Simplest and fastest for typical PCAPs in Python (zero queue overhead), but omits the Load Balancer → Fast Path sharded pipeline that makes the reference C++ architecture stand out on a resume.
2. **Modular Core + Threaded LB → FP Pipeline with `--single` Mode (Selected)**
   - Isolates binary parsing, L7 inspection, bidirectional flow tracking, and rule evaluation into pure, testable core modules, and wires them into a **Reader → Load Balancers → Fast Path Workers → Output Writer** pipeline using bounded `queue.Queue`s and deterministic 5-tuple consistent hashing, while offering `--single` to run the exact same core single-threaded.
   - *Trade-off:* Python's GIL limits raw CPU-bound multi-core speedup with `threading`, so multi-threading demonstrates concurrent pipeline architecture and lock-free per-worker flow tables rather than hardware speedup—while avoiding Windows `multiprocessing` spawn/pickling overhead.
3. **Multiprocess Pipeline + Live Capture / Web UI**
   - Uses `multiprocessing` for true multi-core Fast Path workers and adds live sniffing or a web frontend.
   - *Trade-off:* Adds significant Windows `spawn` IPC complexity, admin/Npcap dependencies, and UI scope unrelated to core DPI correctness.

**Decision:** Approach 2 gives the strongest resume signal—clean modular Python, real protocol depth, faithful concurrent LB→FP pipeline design, `--single` benchmarking baseline, and frictionless execution/testing on Windows and Linux.

## 4. Architecture & Module Design

### Repository Layout
```text
DPI/
├── pyproject.toml                  # Package metadata, console script `dpi-engine`, dev dep `pytest`
├── README.md                       # Architecture, CLI usage, examples, benchmarks
├── src/
│   └── dpi_engine/
│       ├── __init__.py
│       ├── models.py               # FiveTuple, AppType, ConnectionState, PacketAction, Connection, PacketJob, DPIStats
│       ├── pcap.py                 # PcapReader & PcapWriter (endianness-aware, context managers)
│       ├── parser.py               # PacketParser (Ethernet, optional 802.1Q, IPv4, TCP, UDP)
│       ├── inspector.py            # TLS SNI, HTTP Host, DNS QNAME extractors + sni/domain -> AppType mapping
│       ├── rules.py                # RuleManager (IP/CIDR, AppType, domain rules; JSON loader + CLI merge)
│       ├── flow_table.py           # FlowTable & PacketProcessor shared by single-threaded and FastPath workers
│       ├── processing.py           # Shared inspection core: PacketProcessor, routing hash, stats aggregation
│       ├── queues.py               # Bounded queue graph & cancellation/stall-aware transport
│       ├── workers.py              # Pipeline worker graph: OutputWriter, FastPath, LoadBalancer
│       ├── runtime.py              # Worker run state & thread lifecycle (start, join, require_stopped)
│       ├── pipeline.py             # SingleThreadedEngine & MultiThreadedEngine (Reader -> LBs -> FPs -> Writer)
│       ├── report.py               # Report builder, terminal ASCII/Unicode formatter, JSON exporter
│       └── cli.py                  # argparse entrypoint (`dpi-engine`)
├── scripts/
│   ├── generate_test_pcap.py       # Synthetic PCAP fixture generator (TLS SNI, HTTP, DNS, blocked/allowed flows)
│   └── benchmark.py                # Compares `--single` vs `--lbs/--fps` throughput on generated captures
└── tests/
    ├── conftest.py                 # Synthetic packet/PCAP builder fixtures
    ├── test_pcap.py
    ├── test_parser.py
    ├── test_inspector.py
    ├── test_rules.py
    ├── test_flow_table.py
    ├── test_engines.py
    ├── test_pipeline_failures.py
    ├── test_pipeline_shutdown.py
    ├── test_queues.py
    ├── test_runtime.py
    └── test_cli.py
```

### Data Model (`models.py`)
- **`FiveTuple` (frozen dataclass):** `(src_ip: int, dst_ip: int, src_port: int, dst_port: int, protocol: int)`.
  - `canonical() -> tuple[FiveTuple, bool]`: Returns a direction-normalized `FiveTuple` (ordering `(src_ip, src_port)` vs `(dst_ip, dst_port)` lexicographically) and a boolean `is_forward` (`True` if the packet matches the canonical forward orientation, `False` if reversed).
  - `deterministic_hash() -> int`: Deterministic 32-bit hash (via `zlib.crc32` over packed `struct.pack("!IIHHB", ...)`) on the canonical 5-tuple so both directions of a flow always route to the exact same Load Balancer and Fast Path worker reproducibly across runs.
- **`AppType` (Enum):** `UNKNOWN`, `HTTP`, `HTTPS`, `DNS`, `TLS`, `QUIC`, `GOOGLE`, `YOUTUBE`, `FACEBOOK`, `TWITTER`, `INSTAGRAM`, `NETFLIX`, `AMAZON`, `MICROSOFT`, `APPLE`, `WHATSAPP`, `TELEGRAM`, `TIKTOK`, `SPOTIFY`, `ZOOM`, `DISCORD`, `GITHUB`, `CLOUDFLARE`.
- **`ConnectionState` (Enum):** `NEW`, `ESTABLISHED`, `CLASSIFIED`, `BLOCKED`, `CLOSED`.
- **`PacketAction` (Enum):** `FORWARD`, `DROP`.
- **`RawPacket` (dataclass):** `ts_sec: int`, `ts_usec: int`, `orig_len: int`, `data: bytes`.
- **`ParsedPacket` (dataclass):** `packet_id: int`, `raw: RawPacket`, `ethertype: int`, `src_mac: str`, `dst_mac: str`, `is_ipv4: bool`, `src_ip: int`, `dst_ip: int`, `src_port: int`, `dst_port: int`, `protocol: int`, `tcp_flags: int`, `payload: memoryview | bytes`, `five_tuple: FiveTuple | None`.
- **`Connection` (dataclass):** `flow_key: FiveTuple`, `initiator_is_canonical: bool`, `state: ConnectionState`, `app_type: AppType`, `domain: str | None`, `packets_in: int`, `packets_out: int`, `bytes_in: int`, `bytes_out: int`, `first_seen_us: int`, `last_seen_us: int`, `action: PacketAction`, `syn_seen: bool`, `syn_ack_seen: bool`, `fin_seen: bool`, `rst_seen: bool`.
  - Packet direction (`in` vs `out`) is determined relative to the first packet seen on the flow: initiator-to-responder increments `packets_out` / `bytes_out`, and responder-to-initiator increments `packets_in` / `bytes_in`.

### PCAP I/O (`pcap.py`)
- **`PcapReader`:**
  - Reads 24-byte global header (`magic_number`, `version_major`, `version_minor`, `thiszone`, `sigfigs`, `snaplen`, `network`).
  - Supports little-endian (`0xa1b2c3d4`, `0xa1b23c4d`) and big-endian (`0xd4c3b2a1`, `0x4d3cb2a1`), selecting `<` or `>` struct format accordingly.
  - Validates `network == 1` (Ethernet); raises `ValueError` on invalid magic or unsupported link layer.
  - Iterates 16-byte packet headers (`ts_sec`, `ts_usec`, `incl_len`, `orig_len`) + `incl_len` bytes, raising `ValueError` on truncated records.
- **`PcapWriter`:**
  - Writes the 24-byte global header matching the input reader's endianness and parameters (or standard little-endian Ethernet defaults) and appends forwarded `RawPacket` records.

### Binary Parser (`parser.py`)
- **`PacketParser.parse(packet_id: int, raw: RawPacket) -> ParsedPacket`:**
  - Requires at least 14 bytes for Ethernet II. Reads `dst_mac`, `src_mac`, `ethertype`.
  - If `ethertype == 0x8100` (802.1Q VLAN) and at least 18 bytes remain, skips the 4-byte VLAN tag and reads the inner `ethertype`.
  - If `ethertype != 0x0800`, marks `is_ipv4 = False` and returns immediately (non-IPv4 frames are counted as `other_packets` and forwarded).
  - Parses IPv4: checks `version == 4` and `ihl >= 20` and buffer bounds; extracts `protocol`, `src_ip` (uint32), `dst_ip` (uint32), `total_length`. Truncates payload slice to `min(len(raw.data), ip_offset + total_length)` to ignore Ethernet trailing padding.
  - Parses TCP (`protocol == 6`): requires `>= 20` bytes and `data_offset >= 20` within bounds; extracts `src_port`, `dst_port`, `tcp_flags`, `payload`.
  - Parses UDP (`protocol == 17`): requires `>= 8` bytes; extracts `src_port`, `dst_port`, `payload`.
  - On malformed/truncated IPv4/TCP/UDP packets, marks `five_tuple = None` and flags `malformed = True` so the engine counts and safely forwards/skips without crashing.

### Layer 7 Inspector (`inspector.py`)
- **`extract_tls_sni(payload: bytes) -> str | None`:**
  - Checks `len(payload) >= 44`, `payload[0] == 0x16` (TLS Handshake), `payload[1] == 0x03` (TLS major version 3), `payload[5] == 0x01` (Client Hello).
  - Walks Session ID, Cipher Suites, Compression Methods, and Extensions length with strict bounds checking at every offset.
  - Finds extension `0x0000`, validates SNI list length, name type `0x00` (host_name), and decodes ASCII/UTF-8 hostname (lowercased).
- **`extract_http_host(payload: bytes) -> str | None`:**
  - Checks if payload starts with an HTTP/1.x request method (`GET `, `POST `, `PUT `, `DELETE `, `HEAD `, `OPTIONS `, `PATCH `, `CONNECT `).
  - Scans header lines (up to `\r\n\r\n`) case-insensitively for `Host:`, strips whitespace and optional `:port`, and returns lowercased hostname.
- **`extract_dns_query(payload: bytes) -> str | None`:**
  - Validates `len(payload) >= 12` (DNS header), checks `QR == 0` (`(flags & 0x8000) == 0`, standard query) and `QDCOUNT >= 1`.
  - Parses QNAME label sequence starting at byte 12 (`length` byte followed by label bytes until `0x00`, rejecting compressed pointers or malformed lengths that exceed payload bounds), joining labels with `.` (lowercased).
- **`classify_flow(domain: str | None, src_port: int, dst_port: int, protocol: int) -> AppType`:**
  - If `domain` is present, matches case-insensitive substring patterns (e.g. `youtube`/`googlevideo`/`youtu.be` → `YOUTUBE`, `facebook`/`fbcdn` → `FACEBOOK`, `instagram`/`cdninstagram` → `INSTAGRAM`, `twitter`/`twimg`/`x.com` → `TWITTER`, `netflix`/`nflxvideo` → `NETFLIX`, `amazon`/`aws` → `AMAZON`, `microsoft`/`live.com`/`office`/`azure` → `MICROSOFT`, `apple`/`icloud` → `APPLE`, `whatsapp` → `WHATSAPP`, `telegram`/`t.me` → `TELEGRAM`, `tiktok`/`byteoversea` → `TIKTOK`, `spotify`/`scdn` → `SPOTIFY`, `zoom` → `ZOOM`, `discord` → `DISCORD`, `github` → `GITHUB`, `cloudflare` → `CLOUDFLARE`, `google`/`gstatic`/`googleapis` → `GOOGLE`).
  - Falls back to protocol/port heuristics: `DNS` if `53` in `(src_port, dst_port)`, `QUIC` if `protocol == 17` and `443` in `(src_port, dst_port)`, `HTTPS` if `protocol == 6` and `443` in `(src_port, dst_port)` (or `TLS` if TLS Client Hello seen on non-443 port), `HTTP` if `protocol == 6` and `80` in `(src_port, dst_port)` (or HTTP Host extracted), else `UNKNOWN`.

### Rule Engine (`rules.py`)
- **`RuleManager`:**
  - Holds `blocked_networks: list[ipaddress.IPv4Network]`, `blocked_apps: set[AppType]`, `blocked_domains: list[str]` (lowercased substrings).
  - `from_json(path: Path) -> RuleManager`: Expects JSON object with optional keys `"blocked_ips": list[str]`, `"blocked_apps": list[str]`, `"blocked_domains": list[str]`. Validates IPs/CIDRs and app names up front, raising clear `ValueError` on invalid config.
  - `add_ip(value: str)`, `add_app(name: str)`, `add_domain(pattern: str)` for merging CLI flags onto loaded rules.
  - `match(src_ip: int, dst_ip: int, app_type: AppType, domain: str | None) -> str | None`: Checks IP rules against both `src_ip` and `dst_ip` (so return packets of a blocked IP are also blocked), `app_type in blocked_apps`, and `pattern in domain` for `blocked_domains`. Returns a human-readable match reason (e.g. `"ip:192.168.1.50"`, `"app:YouTube"`, `"domain:tiktok"`) or `None`. Thread-safe for concurrent reads (rules are immutable after engine startup).

### Flow Table & Packet Processor (`flow_table.py`)
- **`FlowTable`:**
  - Maps `canonical_five_tuple -> Connection`.
  - `process_packet(parsed: ParsedPacket, rules: RuleManager) -> tuple[PacketAction, Connection | None]`:
    1. Non-IPv4 or malformed packets without a `five_tuple` return `(PacketAction.FORWARD, None)`.
    2. Look up or create `Connection` using `canonical_tuple, is_forward = parsed.five_tuple.canonical()`.
    3. Update packet/byte counters (`packets_out`/`bytes_out` if packet matches initiator direction, else `packets_in`/`bytes_in`), `last_seen_us`, and TCP state flags (`SYN`, `SYN-ACK`, `FIN`, `RST`).
    4. If `connection.action == PacketAction.DROP`, return `(PacketAction.DROP, connection)` immediately (fast-path drop for already-blocked flows).
    5. If `connection.domain is None` and `parsed.payload`: run TLS SNI (for TCP), HTTP Host (for TCP), or DNS Query (for UDP port 53) extraction; update `connection.domain`.
    6. Update `connection.app_type` via `classify_flow(...)` whenever newly classified or upgraded from `UNKNOWN`/`HTTPS`/`HTTP`/`DNS` to a specific app. Transition `state` to `ESTABLISHED` / `CLASSIFIED` / `CLOSED`.
    7. Evaluate `rules.match(parsed.src_ip, parsed.dst_ip, connection.app_type, connection.domain)`. If matched, set `connection.state = ConnectionState.BLOCKED`, `connection.action = PacketAction.DROP`, and return `(PacketAction.DROP, connection)`.
    8. Otherwise return `(PacketAction.FORWARD, connection)`.

### Execution Engines (`pipeline.py`)
- **`SingleThreadedEngine`:**
  - Streams `PcapReader` → `PacketParser` → `FlowTable.process_packet` → `PcapWriter` directly on the calling thread, recording elapsed time and `DPIStats`.
- **`MultiThreadedEngine`:**
  - Configurable `num_lbs: int = 2` and `fps_per_lb: int = 2` (total Fast Path workers = `num_lbs * fps_per_lb`, matching `Packet_analyzer`'s `--lbs` and `--fps` semantics).
  - Topology:
    - **Main / Reader:** Opens `PcapReader`, parses each packet into `ParsedPacket`, hashes `canonical_tuple.deterministic_hash() % num_lbs`, and pushes into `lb_queues[lb_idx]` (bounded `queue.Queue(maxsize=1024)`).
    - **Load Balancers (`LB-0 .. LB-(num_lbs-1)`):** Each pops from its `lb_queue`, computes `(canonical_tuple.deterministic_hash() // num_lbs) % fps_per_lb` (using independent quotient bits so LB selection and FP selection are uncorrelated!) and pushes to `fp_queues[lb_idx][fp_local_idx]`, incrementing `lb_dispatched[lb_idx]`.
    - **Fast Paths (`FP-0 .. FP-(total_fps-1)`):** Each owns a private `FlowTable` (zero lock contention), calls `process_packet`, updates local counters (`fp_processed`, `forwarded`, `dropped`, `tcp`, `udp`, `other`), and pushes forwarded `RawPacket` objects to `output_queue`.
    - **Output Writer Thread:** Pops `RawPacket` objects from `output_queue` and streams them directly via `PcapWriter` (matching `dpi_mt.cpp`).
  - **Packet ordering (design call):** Consistent 5-tuple hashing routes all packets of a bidirectional flow through the same LB and FP FIFO queues, preserving **per-flow** packet ordering in multi-threaded mode while allowing cross-flow interleaving in the output `.pcap`. Strict global capture ordering is preserved in `--single` mode. Parity tests assert identical forwarded packet multisets, per-flow sequences, flow states, and stats rather than byte-identical output `.pcap` order between `--single` and multi-threaded runs.
  - Shutdown & error handling:
    - Reader pushes `None` sentinel to each LB queue on EOF.
    - Each LB pushes `None` to each of its assigned FP queues upon receiving `None`, then exits.
    - Main joins all LBs, joins all FPs, pushes `None` to `output_queue`, joins `OutputWriter`, closes reader/writer, and aggregates `FlowTable`s + per-worker stats into `EngineResult`.
    - Any worker exception — including `BaseException` — is captured and re-raised cleanly after teardown so threads never deadlock. Every queue operation is bounded and cancellation-aware, so a failing worker unblocks its producers and consumers instead of leaving them parked on a full queue.
    - A shared `threading.Event` cancels the whole pipeline on the first worker failure; the original exception object is re-raised after cleanup, and workers that survive the 5s cancel deadline are named in the raised error (as an exception note on the original failure, or as a `PipelineStalled` when there is no primary failure).
    - Every hand-off put carries a wall-clock `stall_timeout` budget (default 60s, configurable, must be finite and positive) so a stage that stops making progress raises `PipelineStalled` naming the exact stage instead of hanging or silently dropping a forwarded packet.
    - `PipelineStage` names every point where progress can stop: the reader dispatch, the LB→FP hand-off, the LB EOF fan-out, the FP→output hand-off, the orchestrator EOF pushes, the three worker-join steps (`load-balancer-join`, `fast-path-join`, `output-writer-join`), and the final teardown (`worker-teardown`). A worker that refuses to return is reported with its stage and its thread name, never silently ignored.

### CLI & Reporting (`cli.py`, `report.py`)
- **CLI flags (`dpi-engine`):**
  - Positional: `input_pcap`, `output_pcap`
  - Rules: `--block-ip` (repeatable), `--block-app` (repeatable), `--block-domain` (repeatable), `--rules <rules.json>`
  - Execution: `--single`, `--lbs <int>` (default 2), `--fps <int>` (default 2)
  - Output: `--report <report.json>`, `--quiet`
- **Terminal Report:** Displays engine mode/worker configuration, active rules, packet & byte totals (TCP/UDP/Other, Forwarded/Dropped), per-LB and per-FP counts (in MT mode), application breakdown table with ASCII percentage bars and `(BLOCKED)` markers, and detected domains/SNIs mapped to apps.
- **JSON Report:** Structured dictionary containing `metadata` (mode, duration_ms, packets_per_sec, lbs, fps), `summary` (total_packets, total_bytes, tcp_packets, udp_packets, other_packets, forwarded_packets, dropped_packets, total_flows, blocked_flows), `thread_stats`, `app_breakdown`, `detected_domains`, and `flows` summary.

## 5. Verification Plan

- Run `pytest` inside a local `.venv` covering:
  - PCAP reader/writer round-trip (little-endian, big-endian, nanosecond magic, malformed truncation errors).
  - Binary parser (Ethernet, 802.1Q VLAN, IPv4 options/IHL, TCP flags, UDP, padding trimming, non-IPv4 pass-through, truncated header safety).
  - L7 inspectors (TLS Client Hello SNI, HTTP `Host` with/without port, DNS `QNAME` multi-label & bounds checks, app classification).
  - Bidirectional flow canonicalization (`packets_in`/`out`, `bytes_in`/`out`, TCP handshake flags, flow-level blocking).
  - RuleManager (IPv4, CIDR, AppType, domain substring, JSON config + CLI override).
  - Engine parity (`SingleThreadedEngine` and `MultiThreadedEngine` produce identical forwarded/dropped counts, per-flow packet sequences, forwarded packet multisets, flow states, and application breakdowns on `test_dpi.pcap`, with strict global capture order verified in `--single` mode).
  - CLI end-to-end execution including `--report` JSON validation.
