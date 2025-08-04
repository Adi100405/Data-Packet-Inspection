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
| **M6** | Single-Threaded & Multi-Threaded LB→FP Pipelines (`pipeline.py`) | Pending | — |
| **M7** | Reporting (`report.py`) & CLI (`cli.py`) | Pending | — |
| **M8** | Test PCAP Generator, Benchmark Script & Portfolio `README.md` | Pending | — |

## Current State & Next Action
- **Completed:** M0–M4, and M5 (`src/dpi_engine/rules.py`, `src/dpi_engine/flow_table.py`, `tests/test_rules.py`, `tests/test_flow_table.py`).
- **Latest Test Run:** `.venv\Scripts\python -m pytest -v` -> `22 passed in 0.17s`.
- **Next Action:** Ask user permission to commit & push M5, then execute Milestone 6 (`src/dpi_engine/pipeline.py`, `tests/conftest.py`, `tests/test_engines.py`).
