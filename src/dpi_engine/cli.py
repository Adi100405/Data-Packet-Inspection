"""Command-line entrypoint for the pure-Python DPI engine."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from dpi_engine.pipeline import MultiThreadedEngine, SingleThreadedEngine
from dpi_engine.report import format_terminal_report, write_json_report
from dpi_engine.rules import RuleManager

_EXIT_OK = 0
_EXIT_RUNTIME = 1
_EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser shared by the console script and tests."""
    parser = argparse.ArgumentParser(
        prog="dpi-engine",
        description=(
            "Inspect a PCAP capture, classify flows with DPI, and write the "
            "forwarded packets to a new capture."
        ),
    )
    parser.add_argument("input_pcap", type=Path, help="capture to inspect")
    parser.add_argument("output_pcap", type=Path, help="capture to write forwarded packets to")
    parser.add_argument(
        "--block-ip",
        action="append",
        default=[],
        metavar="IP",
        help="block an IPv4 address or CIDR block (repeatable)",
    )
    parser.add_argument(
        "--block-app",
        action="append",
        default=[],
        metavar="APP",
        help="block an application type such as YouTube or Netflix (repeatable)",
    )
    parser.add_argument(
        "--block-domain",
        action="append",
        default=[],
        metavar="DOMAIN",
        help="block a domain substring such as youtube.com (repeatable)",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=None,
        metavar="RULES_JSON",
        help="JSON file with blocked_ips, blocked_apps, and blocked_domains",
    )
    parser.add_argument(
        "--single",
        action="store_true",
        help="run on a single thread instead of the Load Balancer -> Fast Path pipeline",
    )
    parser.add_argument("--lbs", type=int, default=2, metavar="N", help="load balancer count")
    parser.add_argument(
        "--fps",
        type=int,
        default=2,
        metavar="N",
        help="fast path count per load balancer",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        metavar="REPORT_JSON",
        help="write a structured JSON report to this path",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="suppress the terminal report and progress output",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse already printed usage/help; convert its exit into a return code.
        return int(exc.code) if isinstance(exc.code, int) else _EXIT_USAGE

    if not args.input_pcap.is_file():
        return _fail(f"input capture not found: {args.input_pcap}")
    if _same_file(args.input_pcap, args.output_pcap):
        return _fail("input and output captures must be different files")
    if args.lbs < 1:
        return _fail(f"--lbs must be >= 1 (got {args.lbs})")
    if args.fps < 1:
        return _fail(f"--fps must be >= 1 (got {args.fps})")

    try:
        rules = _build_rules(args)
    except ValueError as exc:
        return _fail(str(exc))

    if args.single:
        engine: SingleThreadedEngine | MultiThreadedEngine = SingleThreadedEngine(rules)
    else:
        engine = MultiThreadedEngine(rules, num_lbs=args.lbs, fps_per_lb=args.fps)

    try:
        result = engine.run(args.input_pcap, args.output_pcap)
    except Exception as exc:  # noqa: BROAD_EXCEPT_OK - CLI boundary reports instead of crashing
        return _fail(f"engine failed: {exc}", _EXIT_RUNTIME)

    if not args.quiet:
        print(format_terminal_report(result))

    if args.report is not None:
        try:
            write_json_report(result, args.report)
        except OSError as exc:
            return _fail(f"unable to write report {args.report}: {exc}", _EXIT_RUNTIME)
        if not args.quiet:
            print(f"JSON report written to {args.report}")

    return _EXIT_OK


def _build_rules(args: argparse.Namespace) -> RuleManager:
    """Load a rules file (if any) and merge the repeatable CLI flags onto it."""
    rules = RuleManager.from_json(args.rules) if args.rules is not None else RuleManager()
    for value in args.block_ip:
        rules.add_ip(value)
    for value in args.block_app:
        rules.add_app(value)
    for value in args.block_domain:
        rules.add_domain(value)
    return rules


def _same_file(left: Path, right: Path) -> bool:
    """Return whether two paths point at the same location."""
    try:
        return left.resolve() == right.resolve()
    except OSError:
        return False


def _fail(message: str, code: int = _EXIT_USAGE) -> int:
    """Report a user-facing error and return the matching exit code."""
    print(f"dpi-engine: error: {message}", file=sys.stderr)
    return code
