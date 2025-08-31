# AGENTS.md — DPI Engine Project Tracker & Handoff Guide

This file tracks completed milestones, architecture conventions, verification commands, and next steps so any coding agent can pick up seamlessly if context or credits reset.

## Project Overview
- **Goal:** Pure-Python 3.13+ Deep Packet Inspection (DPI) engine inspired by `perryvegehan/Packet_analyzer`, using zero external runtime dependencies (`struct`, `socket`, `threading`, `queue`, `ipaddress`, `zlib`, `argparse`, `json`).
- **Design Spec:** [docs/superpowers/specs/2025-07-08-dpi-engine-design.md](docs/superpowers/specs/2025-07-08-dpi-engine-design.md)
- **Implementation Plan:** [docs/superpowers/plans/2025-07-08-dpi-engine-implementation.md](docs/superpowers/plans/2025-07-08-dpi-engine-implementation.md)

## Workflow Rules (Mandatory)
1. Work in **small milestones** (Tasks 1–8 in the implementation plan).
2. Follow TDD per milestone: failing test -> verify fail -> minimal implementation -> verify pass.
3. **Update this `AGENTS.md` after every milestone** with completed files, test results, and exact next milestone.
4. **ALWAYS ask the user for permission before `git commit` and `git push`.** Never commit or push automatically.
5. Local repository uses **SHA-256 Git object format** (`object-format=sha256`) tracking `origin/main` at `https://github.com/Adi100405/Data-Packet-Inspection.git`.

## Environment & Test Command
- Python: `3.13.14`
- Test runner (once Milestone 1 creates `.venv`): `.venv\Scripts\python -m pytest -v`

## Milestone Status

| Milestone | Scope | Status | Verification |
|---|---|---|---|
| **M0** | Git SHA-256 init, Design Spec, Implementation Plan, `AGENTS.md` | Done | Spec & plan reviewed |
| **M1** | Scaffolding (`pyproject.toml`, `.gitignore`, `.venv`) & `models.py` | Done | `tests/test_models.py` (3/3 passed) |
| **M2** | Endianness-aware PCAP I/O (`pcap.py`) | Done | `tests/test_pcap.py` (6/6 passed, suite 9/9) |
| **M3** | Layer 2–4 Binary Packet Parser (`parser.py`) | Done | `tests/test_parser.py` (5/5 passed, suite 14/14) |
| **M4** | Layer 7 Inspectors & App Classifier (`inspector.py`) | Done | `tests/test_inspector.py` (4/4 passed, suite 18/18) |
| **M5** | Rule Manager (`rules.py`) & Bidirectional Flow Table (`flow_table.py`) | Done | `tests/test_rules.py` + `tests/test_flow_table.py` (4/4 passed, suite 22/22) |
| **M6** | Single-Threaded & Multi-Threaded LB→FP Pipelines (`pipeline.py`, `processing.py`, `workers.py`, `queues.py`, `runtime.py`) | Done | `tests/test_engines.py` + `tests/test_pipeline_failures.py` + `tests/test_pipeline_shutdown.py` + `tests/test_queues.py` + `tests/test_runtime.py` (49/49 passed, suite 71/71) |
| **M7** | Reporting (`report.py`) & CLI (`cli.py`) | Done | `tests/test_report.py` + `tests/test_cli.py` (18/18 passed, suite 89/89) |
| **M8** | Test PCAP Generator, Benchmark Script & Portfolio `README.md` | Done | `tests/test_scripts.py` (3/3 passed, suite 92/92) |

## Current State & Next Action
- **Completed:** M0–M8. Final surfaces: `src/dpi_engine/` (parser, flows, rules, queues, workers, engines, reports, CLI), `scripts/generate_test_pcap.py`, `scripts/benchmark.py`, portfolio `README.md`, and `tests/` (93 tests).
- **Latest Test Run:** `.venv\Scripts\python -m pytest -v` -> `93 passed in 9.48s` (all green; the audit-cleanup commit added one PCAP lifecycle test).
- **Audit backlog cleared:** the M1–M5 no-excuse violations are fixed. `pcap.py` now raises `PcapFormatError` (structured `path`/`detail`) and `PcapStateError` instead of generic `ValueError`/`RuntimeError`, types `__exit__` with `type[BaseException] | None` / `BaseException | None` / `TracebackType | None`, and replaces both broad `except Exception` blocks with open-flag `finally` cleanup; `rules.py` raises `RuleError` (carrying the offending `rule`) and no longer uses mutable dataclasses (`_IPRule` is frozen, `RuleManager` is a plain class); `tests/test_flow_table.py` uses `ParsedPacket` instead of `object`. Remaining generic `ValueError` in `models.AppType.from_name` and the mutable packet/flow/stat records are intentional (enum lookup and stateful runtime data), and the CLI's broad `except` is the documented process boundary. These error types are exported from `dpi_engine`.
- **M6 architecture:** `processing.py` owns the shared inspection core (`PacketProcessor`, `routing_hash`, `account_packet`, `aggregate_stats`); `queues.py` owns the bounded queue graph and transport (`PipelineTopology`, `PipelineQueues`, `QueueBudget`, `InvalidPipelineConfig`, `get_with_cancel`, `put_within`, `put_or_stall`, `PipelineStage`, `PipelineStalled`); `workers.py` owns the worker graph (`PipelineWorker`, `OutputWriterWorker`, `FastPathWorker`, `LoadBalancerWorker`); `runtime.py` owns the worker run state and thread lifecycle (`PipelineRun`, `start_worker`, `join_threads`, `require_stopped`); `pipeline.py` owns orchestration only (`EngineResult`, `SingleThreadedEngine`, `MultiThreadedEngine`). Test packet builders live in `tests/packet_builders.py`.
- **M6 shutdown contract:** every queue operation is bounded and cancellation-aware (`get_with_cancel`/`put_within` poll a shared `threading.Event`); any worker failure — including `BaseException` — records the first exception, sets the cancel event, unblocks every producer/consumer, and the orchestrator re-raises the ORIGINAL exception after joining and closing resources. `queue_size < 1` is rejected by `PipelineTopology` (`InvalidPipelineConfig`, a `ValueError` subclass carrying the offending `setting`) so queues stay bounded and an invalid topology cannot be built. Two allowances: `stall_timeout` (default 60s, constructor argument, must be finite and positive) bounds both a single queue put and the whole drain, so a stage that stops making progress raises `PipelineStalled` naming the exact stage (`PipelineStage`) instead of hanging or silently dropping a packet; a 5s cancel deadline bounds failure teardown, and any worker that survives it is named — as an exception note on the original failure, or as a `PipelineStalled` when there is no primary failure. A load balancer owns the EOF of its fast paths; failure paths rely on cancellation.
- **M7 architecture:** `report.py` owns presentation (`build_report_dict`, `format_terminal_report`, `write_json_report`) and is pure — it never touches the filesystem except in `write_json_report`; terminal output is plain ASCII with app share bars and `(BLOCKED)` markers. `cli.py` owns argument parsing and process exit codes (`main` returns 0/1/2: OK, runtime failure, usage/config error) and never lets an engine exception escape as a traceback. `main` refuses identical input/output capture paths because `PcapWriter` truncates the file `PcapReader` is still streaming from; the rules file (`--rules`) is merged with the repeatable CLI flags, and `--quiet` suppresses stdout only while `--report` still writes JSON.
- **M8 architecture:** `scripts/generate_test_pcap.py` is deterministic (same seed -> byte-identical PCAP) and builds 16 TLS-SNI flows, one HTTP flow, one DNS flow, plus ARP/malformed noise per repeat; `--flow-repeat` scales the capture with fresh ephemeral ports. `scripts/benchmark.py` times `SingleThreadedEngine` vs `MultiThreadedEngine` using each run's `EngineResult.elapsed_sec` (warm-up + N timed runs, temp output), printing packets/sec and Mbit/s. `src/dpi_engine/__main__.py` enables `python -m dpi_engine`. Tests drive the scripts through subprocesses. Observed benchmark (17,800 packets, i7-8550U, CPython 3.13): single 16,126 pps / 9.3 Mbit/s vs 2x2 pipeline 7,345 pps / 4.3 Mbit/s — the README documents the GIL explanation rather than hiding it.
- **Next Action:** Ask user permission to commit & push M8. After that the milestone plan is complete; optional follow-up work is the M1–M5 audit backlog (33 pre-existing violations) or a multiprocessing backend.
