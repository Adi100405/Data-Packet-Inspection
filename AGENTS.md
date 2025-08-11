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
| **M7** | Reporting (`report.py`) & CLI (`cli.py`) | Pending | — |
| **M8** | Test PCAP Generator, Benchmark Script & Portfolio `README.md` | Pending | — |

## Current State & Next Action
- **Completed:** M0–M6 (`src/dpi_engine/pipeline.py`, `src/dpi_engine/processing.py`, `src/dpi_engine/workers.py`, `src/dpi_engine/queues.py`, `src/dpi_engine/runtime.py`, `tests/conftest.py`, `tests/packet_builders.py`, `tests/test_engines.py`, `tests/test_pipeline_failures.py`, `tests/test_pipeline_shutdown.py`, `tests/test_queues.py`, `tests/test_runtime.py`).
- **Latest Test Run:** `.venv\Scripts\python -m pytest -v` -> `71 passed in 4.36s` (stable across repeated runs; the 49 M6 tests passed 20/20 consecutive sessions).
- **Known audit backlog:** the project's no-excuse audit still reports 33 pre-existing violations in the already-committed M1–M5 files (`pcap.py` typed errors/`object` annotations/broad `except`, `rules.py` typed errors/mutable dataclasses, `tests/test_flow_table.py` `object` annotations). M6 files are clean under that audit; the M1–M5 backlog is untracked work for a later milestone.
- **M6 architecture:** `processing.py` owns the shared inspection core (`PacketProcessor`, `routing_hash`, `account_packet`, `aggregate_stats`); `queues.py` owns the bounded queue graph and transport (`PipelineTopology`, `PipelineQueues`, `QueueBudget`, `InvalidPipelineConfig`, `get_with_cancel`, `put_within`, `put_or_stall`, `PipelineStage`, `PipelineStalled`); `workers.py` owns the worker graph (`PipelineWorker`, `OutputWriterWorker`, `FastPathWorker`, `LoadBalancerWorker`); `runtime.py` owns the worker run state and thread lifecycle (`PipelineRun`, `start_worker`, `join_threads`, `require_stopped`); `pipeline.py` owns orchestration only (`EngineResult`, `SingleThreadedEngine`, `MultiThreadedEngine`). Test packet builders live in `tests/packet_builders.py`.
- **M6 shutdown contract:** every queue operation is bounded and cancellation-aware (`get_with_cancel`/`put_within` poll a shared `threading.Event`); any worker failure — including `BaseException` — records the first exception, sets the cancel event, unblocks every producer/consumer, and the orchestrator re-raises the ORIGINAL exception after joining and closing resources. `queue_size < 1` is rejected by `PipelineTopology` (`InvalidPipelineConfig`, a `ValueError` subclass carrying the offending `setting`) so queues stay bounded and an invalid topology cannot be built. Two allowances: `stall_timeout` (default 60s, constructor argument, must be finite and positive) bounds both a single queue put and the whole drain, so a stage that stops making progress raises `PipelineStalled` naming the exact stage (`PipelineStage`) instead of hanging or silently dropping a packet; a 5s cancel deadline bounds failure teardown, and any worker that survives it is named — as an exception note on the original failure, or as a `PipelineStalled` when there is no primary failure. A load balancer owns the EOF of its fast paths; failure paths rely on cancellation.
- **Next Action:** Ask user permission to commit & push M6, then execute Milestone 7 (`src/dpi_engine/report.py`, `src/dpi_engine/cli.py`, `tests/test_report.py`, `tests/test_cli.py`). Decide in M7 whether the CLI rejects identical input/output paths.
