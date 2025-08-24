"""Benchmark the single-threaded and multi-threaded DPI engines.

Throughput comes from each engine run's own ``elapsed_sec`` (packet processing
only), so file open/close and interpreter startup do not distort the numbers.

Usage:
    python scripts/benchmark.py test_dpi.pcap --repeats 5 --lbs 4 --fps 4
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dpi_engine.pipeline import MultiThreadedEngine, SingleThreadedEngine
from dpi_engine.rules import RuleManager


@dataclass(frozen=True, slots=True)
class Measurement:
    """One engine's aggregated timing over all repeats."""

    label: str
    workers: str
    mean_sec: float
    packets: int
    total_bytes: int

    @property
    def packets_per_sec(self) -> float:
        """Mean packet throughput of the measured runs."""
        return self.packets / self.mean_sec if self.mean_sec > 0.0 else 0.0

    @property
    def megabytes_per_sec(self) -> float:
        """Mean wire-bit throughput of the measured runs, in Mbit/s."""
        if self.mean_sec <= 0.0:
            return 0.0
        return (self.total_bytes * 8.0) / self.mean_sec / 1_000_000.0


def measure(
    label: str,
    workers: str,
    engine: SingleThreadedEngine | MultiThreadedEngine,
    input_pcap: Path,
    output_pcap: Path,
    repeats: int,
) -> Measurement:
    """Run one engine once as warm-up, then time ``repeats`` fresh runs."""
    engine.run(input_pcap, output_pcap)
    elapsed: list[float] = []
    packets = 0
    total_bytes = 0
    for _ in range(repeats):
        result = engine.run(input_pcap, output_pcap)
        elapsed.append(result.elapsed_sec)
        packets = result.stats.total_packets
        total_bytes = result.stats.total_bytes
    return Measurement(
        label=label,
        workers=workers,
        mean_sec=sum(elapsed) / len(elapsed),
        packets=packets,
        total_bytes=total_bytes,
    )


def format_table(single: Measurement, multi: Measurement) -> str:
    """Render both measurements plus the multi-threaded speedup as one table."""
    header = (
        f"{'Engine':<28}{'Workers':>10}{'Mean time':>13}"
        f"{'Throughput':>22}{'Mbit/s':>10}"
    )
    rows = [header, "-" * len(header)]
    for measurement in (single, multi):
        time_cell = f"{measurement.mean_sec * 1000.0:,.1f} ms"
        throughput_cell = f"{measurement.packets_per_sec:,.0f} packets/sec"
        rows.append(
            f"{measurement.label:<28}{measurement.workers:>10}"
            f"{time_cell:>13}{throughput_cell:>22}"
            f"{measurement.megabytes_per_sec:>10,.1f}"
        )
    if multi.mean_sec > 0.0:
        speedup = single.mean_sec / multi.mean_sec
        rows.append("")
        rows.append(f"Speedup (multi-threaded vs single-threaded): {speedup:.2f}x")
    return "\n".join(rows)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for the benchmark script."""
    parser = argparse.ArgumentParser(
        prog="benchmark.py",
        description="Compare single-threaded and LB -> FP pipeline throughput.",
    )
    parser.add_argument("input_pcap", type=Path, help="capture to replay")
    parser.add_argument(
        "--repeats",
        type=int,
        default=3,
        metavar="N",
        help="timed runs per engine after a warm-up run (default: 3)",
    )
    parser.add_argument("--lbs", type=int, default=2, metavar="N", help="load balancers")
    parser.add_argument(
        "--fps",
        type=int,
        default=2,
        metavar="N",
        help="fast paths per load balancer",
    )
    parser.add_argument(
        "--queue-size",
        type=int,
        default=1024,
        metavar="N",
        help="bounded queue capacity (default: 1024)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the benchmark and print the comparison table."""
    args = build_parser().parse_args(argv)
    if not args.input_pcap.is_file():
        print(f"error: input capture not found: {args.input_pcap}", file=sys.stderr)
        return 2
    if args.repeats < 1 or args.lbs < 1 or args.fps < 1 or args.queue_size < 1:
        print(
            "error: --repeats, --lbs, --fps, and --queue-size must all be >= 1",
            file=sys.stderr,
        )
        return 2

    rules = RuleManager()
    with tempfile.TemporaryDirectory(prefix="dpi-bench-") as temp_dir:
        output_pcap = Path(temp_dir) / "forwarded.pcap"
        single = measure(
            "Single-threaded",
            "1",
            SingleThreadedEngine(rules),
            args.input_pcap,
            output_pcap,
            args.repeats,
        )
        multi = measure(
            "Multi-threaded (LB -> FP)",
            f"{args.lbs} x {args.fps}",
            MultiThreadedEngine(
                rules,
                num_lbs=args.lbs,
                fps_per_lb=args.fps,
                queue_size=args.queue_size,
            ),
            args.input_pcap,
            output_pcap,
            args.repeats,
        )

    print(f"Input: {args.input_pcap}")
    print(
        f"Packets: {single.packets:,}   Captured bytes: {single.total_bytes:,}   "
        f"Repeats: {args.repeats}"
    )
    print()
    print(format_table(single, multi))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
