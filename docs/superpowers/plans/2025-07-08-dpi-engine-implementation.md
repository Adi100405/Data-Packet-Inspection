# Python DPI Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. After each milestone, update `AGENTS.md` and **ask the user before committing and pushing**.

**Goal:** Build a pure-Python 3.13+ Deep Packet Inspection (DPI) engine with binary Ethernet/IPv4/TCP/UDP parsing, TLS SNI/HTTP Host/DNS query extraction, bidirectional flow tracking, IP/App/Domain blocking rules, a threaded Load Balancer → Fast Path pipeline (plus `--single` mode), JSON/terminal reporting, benchmarks, and a full `pytest` suite.

**Architecture:** Core protocol parsing, L7 inspection, rule matching, and bidirectional flow tracking live in pure, stateless/isolated modules (`models.py`, `pcap.py`, `parser.py`, `inspector.py`, `rules.py`, `flow_table.py`) shared identically by `SingleThreadedEngine` and `MultiThreadedEngine`. In multi-threaded mode, a deterministic CRC32 hash over canonical 5-tuples routes both directions of every flow to the same Load Balancer and isolated Fast Path worker, avoiding flow-table locks while preserving per-flow packet ordering.

**Tech Stack:** Python 3.13 stdlib only at runtime (`struct`, `socket`, `threading`, `queue`, `dataclasses`, `enum`, `ipaddress`, `argparse`, `json`, `pathlib`, `zlib`, `time`); `pytest` in a local `.venv` for testing.

**Spec:** `docs/superpowers/specs/2025-07-08-dpi-engine-design.md`

## Global Constraints
- Zero external runtime dependencies; use only Python 3.13+ standard library in `src/dpi_engine/`.
- `pytest` is a `dev`-only dependency installed in `.venv` via `pyproject.toml` (`[project.optional-dependencies] dev = ["pytest>=8.0"]`).
- Cross-platform Windows + Linux compatibility (no POSIX-only `fork` or `os.uname` assumptions; use `pathlib.Path`).
- Never crash on malformed, truncated, or non-IPv4 packets; count/flag them safely.
- Update `AGENTS.md` after every milestone and **always ask the user before `git commit` and `git push`**.

## Review Focus
- **Truncated or malformed PCAP / packet headers mid-stream:** `PcapReader` must raise `ValueError` on truncated PCAP headers/records; `PacketParser` must mark truncated IPv4/TCP/UDP packets `malformed=True` with `five_tuple=None` without raising `struct.error`. (Pinned in Tasks 2 & 3)
- **Ethernet trailing padding & IPv4/TCP options:** `PacketParser` must trim packet slices using IPv4 `total_length` and skip variable `ihl > 20` and `data_offset > 20` headers before slicing `payload`. (Pinned in Task 3)
- **DNS compression pointers or invalid label lengths:** `extract_dns_query` must reject compressed/out-of-bounds labels cleanly and return `None` instead of looping or crashing. (Pinned in Task 4)
- **TLS Client Hello missing SNI or malformed extension lengths:** `extract_tls_sni` must bounds-check every offset and return `None` safely. (Pinned in Task 4)
- **Empty PCAPs or worker exceptions in `MultiThreadedEngine`:** `MultiThreadedEngine` must handle 0-packet captures and propagate worker exceptions cleanly without deadlocking queues. (Pinned in Task 6)

---

### Milestone 1 (Task 1): Project Scaffolding & Core Data Models

**Files:**
- Create: `pyproject.toml`
- Create: `.gitignore`
- Create: `src/dpi_engine/__init__.py`
- Create: `src/dpi_engine/models.py`
- Test: `tests/test_models.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Produces in `dpi_engine.models`:
  - `FiveTuple(src_ip: int, dst_ip: int, src_port: int, dst_port: int, protocol: int)` with `.reverse() -> FiveTuple`, `.canonical() -> tuple[FiveTuple, bool]`, `.deterministic_hash() -> int`, `.format_ip(ip_int: int) -> str`
  - `AppType(Enum)`, `ConnectionState(Enum)`, `PacketAction(Enum)`
  - `RawPacket(ts_sec: int, ts_usec: int, orig_len: int, data: bytes)`
  - `ParsedPacket(...)`
  - `Connection(...)`
  - `DPIStats`, `ThreadStats`

- [ ] **Step 1: Create `pyproject.toml`, `.gitignore`, and `.venv` with `pytest`**

Create `pyproject.toml` with `requires-python = ">=3.11"`, `dependencies = []`, `[project.optional-dependencies] dev = ["pytest>=8.0"]`, `[project.scripts] dpi-engine = "dpi_engine.cli:main"`, and `src` package discovery. Create `.gitignore` ignoring `.venv/`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `*.egg-info/`, and generated `output.pcap` / `report.json`. Create `.venv` and install editable package with `[dev]` (`python -m venv .venv && .venv\Scripts\pip install -e ".[dev]"`).

- [ ] **Step 2: Write the failing test in `tests/test_models.py`**

```python
import socket, struct
from dpi_engine.models import FiveTuple, AppType, ConnectionState, PacketAction, RawPacket, Connection, DPIStats

def _ip(addr: str) -> int:
    return struct.unpack("!I", socket.inet_aton(addr))[0]

def test_five_tuple_canonical_bidirectional_and_deterministic_hash():
    fwd = FiveTuple(_ip("192.168.1.10"), _ip("142.250.185.206"), 54321, 443, 6)
    rev = FiveTuple(_ip("142.250.185.206"), _ip("192.168.1.10"), 443, 54321, 6)
    c_fwd, is_fwd = fwd.canonical()
    c_rev, is_rev = rev.canonical()
    assert c_fwd == c_rev
    assert is_fwd != is_rev
    assert c_fwd.deterministic_hash() == c_rev.deterministic_hash()
    assert fwd.reverse() == rev

def test_enums_and_connection_defaults():
    assert AppType.YOUTUBE.value == "YouTube"
    assert ConnectionState.NEW.name == "NEW"
    assert PacketAction.FORWARD.name == "FORWARD"
```

- [ ] **Step 3: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_models.py -v`
Expected: FAIL (`ModuleNotFoundError` / `ImportError`).

- [ ] **Step 4: Implement `src/dpi_engine/__init__.py` and `src/dpi_engine/models.py`**

Implement `FiveTuple` (frozen dataclass with `canonical()`, `reverse()`, `deterministic_hash()` via `zlib.crc32(struct.pack("!IIHHB", ...))`, `format_ip()`), `AppType` (with human-readable string values like `"YouTube"`, `"HTTPS"`, `"Unknown"`), `ConnectionState`, `PacketAction`, `RawPacket`, `ParsedPacket`, `Connection`, `DPIStats`, and `ThreadStats`.

- [ ] **Step 5: Run test to verify it passes**

Run: `.venv\Scripts\python -m pytest tests/test_models.py -v`
Expected: PASS.

- [ ] **Step 6: Update `AGENTS.md` and ask user before committing & pushing Milestone 1**

---

### Milestone 2 (Task 2): Endianness-Aware PCAP Reader & Writer

**Files:**
- Create: `src/dpi_engine/pcap.py`
- Test: `tests/test_pcap.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `dpi_engine.models.RawPacket`
- Produces in `dpi_engine.pcap`:
  - `PcapGlobalHeader(magic_number: int, version_major: int, version_minor: int, thiszone: int, sigfigs: int, snaplen: int, network: int, endian: str, is_nanosecond: bool)`
  - `PcapReader(path: str | Path)` (context manager + iterator yielding `RawPacket`, `.header: PcapGlobalHeader`)
  - `PcapWriter(path: str | Path, header: PcapGlobalHeader | None = None)` (context manager, `.write(pkt: RawPacket) -> None`)

- [ ] **Step 1: Write the failing test in `tests/test_pcap.py`**

```python
import struct, pytest
from pathlib import Path
from dpi_engine.models import RawPacket
from dpi_engine.pcap import PcapReader, PcapWriter, PcapGlobalHeader

def test_pcap_round_trip_little_and_big_endian(tmp_path: Path):
    for endian, magic in (("<", 0xA1B2C3D4), (">", 0xD4C3B2A1), ("<", 0xA1B23C4D)):
        p = tmp_path / f"test_{magic:x}.pcap"
        ghdr = struct.pack(f"{endian}IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
        payload = b"\x00" * 20
        phdr = struct.pack(f"{endian}IIII", 1700000000, 12345, len(payload), len(payload))
        p.write_bytes(ghdr + phdr + payload)
        with PcapReader(p) as reader:
            pkts = list(reader)
            out = tmp_path / f"out_{magic:x}.pcap"
            with PcapWriter(out, reader.header) as writer:
                for pkt in pkts:
                    writer.write(pkt)
        assert len(pkts) == 1
        assert pkts[0].data == payload
        assert out.read_bytes() == p.read_bytes()

def test_pcap_rejects_invalid_magic_and_truncated_record(tmp_path: Path):
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"NOTAPCAP" + b"\x00" * 16)
    with pytest.raises(ValueError):
        with PcapReader(bad):
            pass

    trunc = tmp_path / "trunc.pcap"
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    phdr = struct.pack("<IIII", 1, 2, 50, 50)
    trunc.write_bytes(ghdr + phdr + b"\x00" * 10)
    with pytest.raises(ValueError):
        with PcapReader(trunc) as r:
            list(r)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_pcap.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/pcap.py`**

Implement `PcapGlobalHeader`, `PcapReader`, and `PcapWriter`. Handle little-endian (`0xA1B2C3D4`, `0xA1B23C4D`) and big-endian (`0xD4C3B2A1` / swapped reads of `0x4D3CB2A1` — unpack first 4 bytes as `<I` and check `0xA1B2C3D4`, `0xD4C3B2A1`, `0xA1B23C4D`, `0x4D3CB2A1`), validate `network == 1`, and preserve exact header endianness/magic on write.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv\Scripts\python -m pytest tests/test_pcap.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 2**

---

### Milestone 3 (Task 3): Layer 2–4 Binary Packet Parser

**Files:**
- Create: `src/dpi_engine/parser.py`
- Test: `tests/test_parser.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `RawPacket`, `ParsedPacket`, `FiveTuple` from `dpi_engine.models`
- Produces in `dpi_engine.parser`:
  - `PacketParser.parse(packet_id: int, raw: RawPacket) -> ParsedPacket`
  - TCP flag constants: `TCP_FIN = 0x01`, `TCP_SYN = 0x02`, `TCP_RST = 0x04`, `TCP_PSH = 0x08`, `TCP_ACK = 0x10`

- [ ] **Step 1: Write the failing test in `tests/test_parser.py`**

```python
import socket, struct
from dpi_engine.models import RawPacket
from dpi_engine.parser import PacketParser, TCP_SYN, TCP_ACK

def _eth_ipv4_tcp(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes, vlan: int | None = None, ip_opts: bytes = b"", tcp_opts: bytes = b"", trail_pad: bytes = b"") -> RawPacket:
    ihl = (20 + len(ip_opts)) // 4
    doff = (20 + len(tcp_opts)) // 4
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, doff << 4, TCP_SYN | TCP_ACK, 65535, 0, 0) + tcp_opts
    total_len = 20 + len(ip_opts) + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total_len, 1, 0, 64, 6, 0, socket.inet_aton(src_ip), socket.inet_aton(dst_ip)) + ip_opts
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55"
    eth_hdr += struct.pack("!HH", 0x8100, vlan) + struct.pack("!H", 0x0800) if vlan is not None else struct.pack("!H", 0x0800)
    return RawPacket(1, 0, len(eth_hdr + ip_hdr + tcp_hdr + payload + trail_pad), eth_hdr + ip_hdr + tcp_hdr + payload + trail_pad)

def test_parser_handles_vlan_options_and_trims_padding():
    raw = _eth_ipv4_tcp("192.168.1.2", "8.8.8.8", 12345, 443, b"HELLO", vlan=100, ip_opts=b"\x01\x01\x01\x01", tcp_opts=b"\x01\x01\x01\x01", trail_pad=b"\x00" * 12)
    parsed = PacketParser.parse(1, raw)
    assert parsed.is_ipv4 and not parsed.malformed
    assert parsed.five_tuple is not None
    assert parsed.five_tuple.src_port == 12345 and parsed.five_tuple.dst_port == 443
    assert parsed.tcp_flags == (TCP_SYN | TCP_ACK)
    assert bytes(parsed.payload) == b"HELLO"

def test_parser_non_ipv4_and_truncated_safe():
    arp = RawPacket(1, 0, 42, b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28)
    p_arp = PacketParser.parse(1, arp)
    assert not p_arp.is_ipv4 and not p_arp.malformed and p_arp.five_tuple is None

    trunc_ip = RawPacket(1, 0, 20, b"\xff" * 12 + struct.pack("!H", 0x0800) + b"\x45\x00\x00\x28\x00\x01")
    p_trunc = PacketParser.parse(2, trunc_ip)
    assert p_trunc.malformed and p_trunc.five_tuple is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_parser.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/parser.py`**

Parse Ethernet II (14 bytes), optional 802.1Q VLAN (`0x8100`, 4 bytes), IPv4 (`ihl * 4 >= 20`, `total_length` clamp), TCP (`data_offset * 4 >= 20`, flags), UDP (`8` bytes). Set `malformed=True` and `five_tuple=None` on any bounds or header-length violation.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv\Scripts\python -m pytest tests/test_parser.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 3**

---

### Milestone 4 (Task 4): Layer 7 Inspectors & App Classifier

**Files:**
- Create: `src/dpi_engine/inspector.py`
- Test: `tests/test_inspector.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `AppType` from `dpi_engine.models`
- Produces in `dpi_engine.inspector`:
  - `extract_tls_sni(payload: bytes | memoryview) -> str | None`
  - `extract_http_host(payload: bytes | memoryview) -> str | None`
  - `extract_dns_query(payload: bytes | memoryview) -> str | None`
  - `classify_flow(domain: str | None, src_port: int, dst_port: int, protocol: int, tls_seen: bool = False, http_seen: bool = False) -> AppType`

- [ ] **Step 1: Write the failing test in `tests/test_inspector.py`**

Write tests verifying:
1. Valid TLS Client Hello with SNI `www.YouTube.com` extracts `"www.youtube.com"`; Client Hello without SNI or truncated extensions returns `None` without raising.
2. HTTP `GET / HTTP/1.1\r\nHost: api.GitHub.com:8080\r\n\r\n` extracts `"api.github.com"`.
3. DNS standard query for `www.netflix.com` (`QR=0`, `QDCOUNT=1`) extracts `"www.netflix.com"`; DNS response (`QR=1`) or compressed pointer `0xC0` / out-of-bounds label length returns `None` safely.
4. `classify_flow` maps domains (`youtube`, `googlevideo`, `fbcdn`, `github`, `discord`, etc.) and port/protocol fallbacks (`UDP/53 -> DNS`, `UDP/443 -> QUIC`, `TCP/443 -> HTTPS`, `TCP/80 -> HTTP`).

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_inspector.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/inspector.py`**

Implement `extract_tls_sni`, `extract_http_host`, `extract_dns_query`, and `classify_flow` with strict bounds checking at every offset.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv\Scripts\python -m pytest tests/test_inspector.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 4**

---

### Milestone 5 (Task 5): Rule Manager & Bidirectional Flow Table

**Files:**
- Create: `src/dpi_engine/rules.py`
- Create: `src/dpi_engine/flow_table.py`
- Test: `tests/test_rules.py`
- Test: `tests/test_flow_table.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `FiveTuple`, `AppType`, `ConnectionState`, `PacketAction`, `ParsedPacket`, `Connection` from `dpi_engine.models`; `extract_*`, `classify_flow` from `dpi_engine.inspector`; `TCP_SYN`, `TCP_ACK`, `TCP_FIN`, `TCP_RST` from `dpi_engine.parser`
- Produces:
  - `dpi_engine.rules.RuleManager`: `.from_json(path: Path) -> RuleManager`, `.add_ip(value: str)`, `.add_app(name: str)`, `.add_domain(pattern: str)`, `.match(src_ip: int, dst_ip: int, app_type: AppType, domain: str | None) -> str | None`, `.describe() -> list[str]`
  - `dpi_engine.flow_table.FlowTable`: `.process_packet(parsed: ParsedPacket, rules: RuleManager) -> tuple[PacketAction, Connection | None]`, `.connections: dict[FiveTuple, Connection]`

- [ ] **Step 1: Write failing tests in `tests/test_rules.py` and `tests/test_flow_table.py`**

Test:
- `RuleManager`: exact IPv4 + CIDR matching against both `src_ip` and `dst_ip`, case-insensitive `AppType` matching, domain substring matching, `from_json`, invalid IP/app raising `ValueError`.
- `FlowTable`: bidirectional TCP flow (`client->server SYN`, `server->client SYN-ACK`, `client->server Client Hello SNI=www.youtube.com`, `server->client response`) shares one `Connection`, accurately increments `packets_out`/`packets_in` and `bytes_out`/`bytes_in`, tracks `syn_seen`/`syn_ack_seen`, classifies `AppType.YOUTUBE`, and drops Client Hello + subsequent packets when `YouTube` is blocked.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv\Scripts\python -m pytest tests/test_rules.py tests/test_flow_table.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/rules.py` and `src/dpi_engine/flow_table.py`**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv\Scripts\python -m pytest tests/test_rules.py tests/test_flow_table.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 5**

---

### Milestone 6 (Task 6): Single-Threaded & Multi-Threaded LB→FP Pipelines

**Files:**
- Create: `src/dpi_engine/pipeline.py`
- Create: `src/dpi_engine/processing.py` (shared inspection core)
- Create: `src/dpi_engine/queues.py` (bounded queue graph & cancellation/stall-aware transport)
- Create: `src/dpi_engine/workers.py` (worker graph)
- Create: `src/dpi_engine/runtime.py` (run state & thread lifecycle)
- Create: `tests/conftest.py`
- Test: `tests/test_engines.py`
- Test: `tests/test_pipeline_failures.py`
- Test: `tests/test_pipeline_shutdown.py`
- Test: `tests/test_queues.py`
- Test: `tests/test_runtime.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `PcapReader`, `PcapWriter`, `PacketParser`, `RuleManager`, `FlowTable`, `DPIStats`, `ThreadStats`, `Connection`, `AppType`, `PacketAction`
- Produces in `dpi_engine.pipeline`:
  - `EngineResult(stats: DPIStats, thread_stats: ThreadStats, connections: list[Connection], elapsed_sec: float, mode: str, num_lbs: int, fps_per_lb: int, active_rules: list[str])`
  - `SingleThreadedEngine(rules: RuleManager).run(input_pcap: Path, output_pcap: Path) -> EngineResult`
  - `MultiThreadedEngine(rules: RuleManager, num_lbs: int = 2, fps_per_lb: int = 2, queue_size: int = 1024, stall_timeout: float | None = None).run(input_pcap: Path, output_pcap: Path) -> EngineResult`

- [ ] **Step 1: Create `tests/conftest.py` with synthetic PCAP/packet builders and write failing tests in `tests/test_engines.py`**

Test:
- Multi-flow PCAP containing TLS SNI (`youtube.com`, `github.com`), HTTP (`example.com`), DNS (`discord.com`), and ARP/non-IPv4 frames.
- Parity between `SingleThreadedEngine` and `MultiThreadedEngine(num_lbs=2, fps_per_lb=2)`: identical `total_packets`, `forwarded_packets`, `dropped_packets`, `tcp_packets`, `udp_packets`, `other_packets`, forwarded packet multiset, per-flow ordering, and `AppType` counts.
- Empty (0-packet) valid PCAP produces 0 packets without hanging.
- Worker failure propagates cleanly without queue deadlock.

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_engines.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/pipeline.py`**

Implement `EngineResult`, `SingleThreadedEngine`, and `MultiThreadedEngine` with bounded `queue.Queue`, independent LB/FP hash bits (`h % num_lbs` and `(h // num_lbs) % fps_per_lb`), sentinel `None` shutdown, and exception capture/re-raise. Every hand-off put carries a `stall_timeout` budget and raises `PipelineStalled` naming the stage when a stage stops making progress; any worker failure (including `BaseException`) cancels the shared run and the original exception is re-raised after cleanup.

- [ ] **Step 4: Run test to verify it passes**

Run: `.venv\Scripts\python -m pytest tests/test_engines.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 6**

---

### Milestone 7 (Task 7): Reporting & CLI Entrypoint

**Files:**
- Create: `src/dpi_engine/report.py`
- Create: `src/dpi_engine/cli.py`
- Test: `tests/test_report.py`
- Test: `tests/test_cli.py`
- Modify: `AGENTS.md`

**Interfaces:**
- Consumes: `EngineResult`, `AppType`, `ConnectionState`, `FiveTuple`
- Produces:
  - `dpi_engine.report.build_report_dict(result: EngineResult) -> dict[str, Any]`
  - `dpi_engine.report.format_terminal_report(result: EngineResult) -> str`
  - `dpi_engine.report.write_json_report(result: EngineResult, path: Path) -> None`
  - `dpi_engine.cli.main(argv: list[str] | None = None) -> int`

- [ ] **Step 1: Write failing tests in `tests/test_report.py` and `tests/test_cli.py`**

Verify terminal report includes packet totals, LB/FP thread stats in MT mode, app breakdown bars with `(BLOCKED)` annotations, and detected domains; JSON report validates schema (`metadata`, `summary`, `thread_stats`, `app_breakdown`, `detected_domains`, `flows`); CLI parses `--block-ip`, `--block-app`, `--block-domain`, `--rules`, `--report`, `--single`, `--lbs`, `--fps`, `--quiet` and exits non-zero cleanly on missing input or invalid rules.

- [ ] **Step 2: Run tests to verify they fail**

Run: `.venv\Scripts\python -m pytest tests/test_report.py tests/test_cli.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `src/dpi_engine/report.py` and `src/dpi_engine/cli.py`**

- [ ] **Step 4: Run tests to verify they pass**

Run: `.venv\Scripts\python -m pytest tests/test_report.py tests/test_cli.py -v`
Expected: PASS.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 7**

---

### Milestone 8 (Task 8): Test PCAP Generator, Benchmark Script & Portfolio README

**Files:**
- Create: `scripts/generate_test_pcap.py`
- Create: `scripts/benchmark.py`
- Create: `tests/test_scripts.py`
- Modify: `README.md`
- Modify: `AGENTS.md`

**Interfaces:**
- Produces runnable CLI scripts `scripts/generate_test_pcap.py` (generating realistic multi-app PCAPs) and `scripts/benchmark.py` (comparing `--single` vs `--lbs/--fps` throughput in packets/sec and Mbps).

- [ ] **Step 1: Write failing test in `tests/test_scripts.py`**

Test running `scripts/generate_test_pcap.py` to generate a temporary PCAP and passing it through `dpi-engine` CLI with blocking rules, verifying expected classifications and blocks; test `scripts/benchmark.py` runs cleanly on a small synthetic capture.

- [ ] **Step 2: Run test to verify it fails**

Run: `.venv\Scripts\python -m pytest tests/test_scripts.py -v`
Expected: FAIL.

- [ ] **Step 3: Implement `scripts/generate_test_pcap.py` and `scripts/benchmark.py`, and run full test suite + real benchmark**

Run: `.venv\Scripts\python -m pytest -v` and `.venv\Scripts\python scripts/benchmark.py`.

- [ ] **Step 4: Write portfolio-grade `README.md`**

Document architecture diagram, pure-stdlib binary parsing highlights, bidirectional flow tracking, DNS/HTTP/TLS SNI inspection, CLI & JSON rule examples, full `pytest` results, and observed benchmark numbers from Step 3.

- [ ] **Step 5: Update `AGENTS.md` and ask user before committing & pushing Milestone 8**
