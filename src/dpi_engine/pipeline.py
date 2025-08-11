"""Single-threaded and multi-threaded DPI pipeline engines."""

from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from dpi_engine.models import Connection, DPIStats, PacketAction, ThreadStats
from dpi_engine.pcap import PcapReader, PcapWriter
from dpi_engine.parser import PacketParser
from dpi_engine.processing import (
    PacketProcessor,
    RoutedPacket,
    aggregate_stats,
    routing_hash,
)
from dpi_engine.queues import (
    InvalidPipelineConfig,
    PipelineQueues,
    PipelineStage,
    PipelineStalled,
    PipelineTopology,
    QueueBudget,
    put_or_stall,
)
from dpi_engine.rules import RuleManager
from dpi_engine.runtime import (
    PipelineRun,
    join_threads,
    require_stopped,
    start_worker,
)
from dpi_engine.workers import (
    FastPathWorker,
    LoadBalancerWorker,
    OutputWriterWorker,
    WorkerContext,
    WorkerErrors,
)

_STALL_TIMEOUT_SEC = 60.0
_CANCEL_TIMEOUT_SEC = 5.0


@dataclass(frozen=True, slots=True)
class EngineResult:
    """Aggregated outcome of a DPI processing run."""

    stats: DPIStats
    thread_stats: ThreadStats
    connections: list[Connection]
    elapsed_sec: float
    mode: str
    num_lbs: int
    fps_per_lb: int
    active_rules: list[str]


class SingleThreadedEngine:
    """Single-threaded streaming DPI engine preserving global capture packet order."""

    def __init__(self, rules: RuleManager | None = None) -> None:
        self.rules = rules if rules is not None else RuleManager()

    def run(self, input_pcap: str | Path, output_pcap: str | Path) -> EngineResult:
        """Run inspection single-threaded on the calling thread."""
        processor = PacketProcessor(self.rules)

        with PcapReader(input_pcap) as reader, PcapWriter(output_pcap, reader.header) as writer:
            start_time = time.perf_counter()
            for packet_id, raw in enumerate(reader, start=1):
                parsed = PacketParser.parse(packet_id, raw)
                action = processor.process(parsed)
                if action == PacketAction.FORWARD:
                    writer.write(raw)
            elapsed = time.perf_counter() - start_time

        thread_stats = ThreadStats(fp_processed={0: processor.stats.total_packets})
        return EngineResult(
            stats=processor.stats,
            thread_stats=thread_stats,
            connections=processor.connections,
            elapsed_sec=elapsed,
            mode="single",
            num_lbs=0,
            fps_per_lb=0,
            active_rules=self.rules.describe(),
        )


class MultiThreadedEngine:
    """Multi-threaded pipeline with Reader -> LoadBalancers -> FastPaths -> OutputWriter.

    The worker counts, queue size, and stall allowance are named constructor
    settings, validated once at construction so an invalid pipeline cannot be
    built in the first place.
    """

    def __init__(
        self,
        rules: RuleManager | None = None,
        num_lbs: int = 2,
        fps_per_lb: int = 2,
        queue_size: int = 1024,
        stall_timeout: float | None = None,
    ) -> None:
        topology = PipelineTopology(
            num_lbs=num_lbs,
            fps_per_lb=fps_per_lb,
            queue_size=queue_size,
        )
        timeout = _STALL_TIMEOUT_SEC if stall_timeout is None else stall_timeout
        if not math.isfinite(timeout) or timeout <= 0:
            raise InvalidPipelineConfig(
                "stall_timeout", timeout, "a finite positive number"
            )
        self.rules = rules if rules is not None else RuleManager()
        self.topology = topology
        self.num_lbs = topology.num_lbs
        self.fps_per_lb = topology.fps_per_lb
        self.total_fps = topology.total_fps
        self.queue_size = topology.queue_size
        self.stall_timeout = timeout

    def run(self, input_pcap: str | Path, output_pcap: str | Path) -> EngineResult:
        """Run inspection across the concurrent Load Balancer -> Fast Path pipeline."""
        queues = PipelineQueues.build(self.topology)
        context = WorkerContext(
            rules=self.rules,
            budget=QueueBudget(threading.Event(), self.stall_timeout),
            errors=WorkerErrors(),
        )

        with PcapReader(input_pcap) as reader, PcapWriter(output_pcap, reader.header) as writer:
            run = self._start_workers(writer, queues, context)
            start_time = time.perf_counter()
            reader_failure: BaseException | None = None
            stuck_workers: list[str] = []
            try:
                self._pump_reader(reader, run)
                self._shutdown(run)
            except BaseException as exc:  # noqa: BROAD_EXCEPT_OK - orchestrator boundary
                # Capture the failure, tear the pipeline down, then re-raise the
                # original error once the workers and files are cleaned up.
                reader_failure = exc
            finally:
                context.cancel.set()
                stuck_workers = join_threads(
                    run.threads,
                    time.monotonic() + _CANCEL_TIMEOUT_SEC,
                )
            elapsed = time.perf_counter() - start_time

        failure = context.errors.first if context.errors.first is not None else reader_failure
        if failure is not None:
            if stuck_workers:
                failure.add_note(f"pipeline workers did not stop: {', '.join(stuck_workers)}")
            raise failure
        if stuck_workers:
            raise PipelineStalled(
                PipelineStage.WORKER_TEARDOWN,
                f"workers did not stop: {', '.join(stuck_workers)}",
            )

        thread_stats = ThreadStats(
            lb_dispatched={i: worker.dispatched for i, worker in enumerate(run.load_balancers)},
            fp_processed={i: worker.processed for i, worker in enumerate(run.fast_paths)},
        )
        connections = [
            connection
            for worker in run.fast_paths
            for connection in worker.processor.connections
        ]

        return EngineResult(
            stats=aggregate_stats([worker.processor.stats for worker in run.fast_paths]),
            thread_stats=thread_stats,
            connections=connections,
            elapsed_sec=elapsed,
            mode="multi-threaded",
            num_lbs=self.num_lbs,
            fps_per_lb=self.fps_per_lb,
            active_rules=self.rules.describe(),
        )

    def _start_workers(
        self,
        writer: PcapWriter,
        queues: PipelineQueues,
        context: WorkerContext,
    ) -> PipelineRun:
        """Create and start every worker thread of the run."""
        writer_worker = OutputWriterWorker(writer, queues, context)
        fast_paths = [
            FastPathWorker(index, queues, context) for index in range(self.total_fps)
        ]
        load_balancers = [
            LoadBalancerWorker(index, queues, context) for index in range(self.num_lbs)
        ]
        started: list[threading.Thread] = []
        try:
            writer_thread = start_worker(writer_worker, started)
            fast_path_threads = [start_worker(worker, started) for worker in fast_paths]
            load_balancer_threads = [start_worker(worker, started) for worker in load_balancers]
        except BaseException as exc:  # noqa: BROAD_EXCEPT_OK - orchestrator boundary
            # A failed start must not leave the already started workers behind.
            context.cancel.set()
            survivors = join_threads(started, time.monotonic() + _CANCEL_TIMEOUT_SEC)
            if survivors:
                exc.add_note(f"pipeline workers did not stop: {', '.join(survivors)}")
            raise
        return PipelineRun(
            queues=queues,
            context=context,
            writer_worker=writer_worker,
            fast_paths=fast_paths,
            load_balancers=load_balancers,
            writer_thread=writer_thread,
            fast_path_threads=fast_path_threads,
            load_balancer_threads=load_balancer_threads,
        )

    def _pump_reader(self, reader: PcapReader, run: PipelineRun) -> None:
        """Read the capture and dispatch every packet to its load balancer."""
        for packet_id, raw in enumerate(reader, start=1):
            if run.context.cancel.is_set():
                return
            parsed = PacketParser.parse(packet_id, raw)
            job = RoutedPacket(parsed=parsed, route_hash=routing_hash(parsed))
            lb_index = job.route_hash % self.num_lbs
            dispatched = put_or_stall(
                run.queues.lb_queues[lb_index],
                job,
                run.context.budget,
                PipelineStage.READER_DISPATCH,
            )
            if not dispatched:
                return

    def _shutdown(self, run: PipelineRun) -> None:
        """Send EOF through the pipeline and wait for every worker to finish."""
        deadline = time.monotonic() + self.stall_timeout
        for lb_queue in run.queues.lb_queues:
            delivered = put_or_stall(
                lb_queue,
                None,
                run.context.budget.with_timeout(deadline - time.monotonic()),
                PipelineStage.ORCHESTRATOR_LB_EOF,
            )
            if not delivered:
                return
        require_stopped(run.load_balancer_threads, deadline, PipelineStage.LOAD_BALANCER_JOIN)

        # Each load balancer owns the EOF of its fast paths, so the shards stop
        # on their own; a failed load balancer cancels the pipeline instead.
        require_stopped(run.fast_path_threads, deadline, PipelineStage.FAST_PATH_JOIN)

        delivered = put_or_stall(
            run.queues.output_queue,
            None,
            run.context.budget.with_timeout(deadline - time.monotonic()),
            PipelineStage.ORCHESTRATOR_OUTPUT_EOF,
        )
        if not delivered:
            return
        require_stopped([run.writer_thread], deadline, PipelineStage.OUTPUT_WRITER_JOIN)
