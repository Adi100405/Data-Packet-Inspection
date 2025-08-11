"""Tests for the pipeline queue transport and worker stage hand-offs."""

from __future__ import annotations

import queue
import threading

import pytest

from dpi_engine.parser import PacketParser
from dpi_engine.processing import RoutedPacket
from dpi_engine.queues import (
    InvalidPipelineConfig,
    PipelineCancelled,
    PipelineQueues,
    PipelineStage,
    PipelineStalled,
    PipelineTopology,
    QueueBudget,
    get_with_cancel,
    put_or_stall,
    put_within,
)
from dpi_engine.rules import RuleManager
from dpi_engine.workers import (
    FastPathWorker,
    LoadBalancerWorker,
    WorkerContext,
    WorkerErrors,
)
from packet_builders import make_raw_tcp_packet


def _context(stall_timeout: float = 0.05) -> WorkerContext:
    """Build a worker context with a short stall allowance."""
    return WorkerContext(
        rules=RuleManager(),
        budget=QueueBudget(threading.Event(), stall_timeout),
        errors=WorkerErrors(),
    )


def _job(packet_id: int = 1) -> RoutedPacket:
    """Build one routed TCP packet."""
    raw = make_raw_tcp_packet("192.168.1.10", "93.184.216.34", 40000, 80, 0x02)
    return RoutedPacket(parsed=PacketParser.parse(packet_id, raw), route_hash=0)


@pytest.mark.parametrize(
    ("settings", "setting"),
    [
        ({"num_lbs": 0}, "num_lbs"),
        ({"fps_per_lb": 0}, "fps_per_lb"),
        ({"queue_size": 0}, "queue_size"),
    ],
)
def test_pipeline_topology_rejects_settings_it_cannot_build(
    settings: dict[str, int],
    setting: str,
) -> None:
    """Given a topology that cannot describe a pipeline, the error names the setting."""
    topology = {"num_lbs": 1, "fps_per_lb": 1, "queue_size": 1, **settings}

    with pytest.raises(InvalidPipelineConfig) as exc_info:
        PipelineTopology(**topology)

    assert exc_info.value.setting == setting


def test_put_within_returns_false_when_the_budget_expires() -> None:
    """Given a full queue, the put gives up once its budget is spent."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    target.put(1)

    delivered = put_within(target, 2, QueueBudget(threading.Event(), 0.05))

    assert delivered is False
    assert target.get_nowait() == 1


def test_put_within_returns_false_for_an_exhausted_budget() -> None:
    """Given a budget that is already spent, the put gives up without waiting."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    target.put(1)

    delivered = put_within(target, 2, QueueBudget(threading.Event(), -1.0))

    assert delivered is False
    assert target.get_nowait() == 1


def test_put_or_stall_reports_a_stage_for_an_exhausted_budget() -> None:
    """Given a budget that is already spent, the stage is reported instead of hanging."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    target.put(1)

    with pytest.raises(PipelineStalled) as exc_info:
        put_or_stall(
            target,
            2,
            QueueBudget(threading.Event(), -1.0),
            PipelineStage.FAST_PATH_HAND_OFF,
        )

    assert exc_info.value.stage is PipelineStage.FAST_PATH_HAND_OFF


def test_put_within_returns_false_when_the_run_is_cancelled() -> None:
    """Given a cancelled run, the put gives up immediately."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    cancel = threading.Event()
    cancel.set()

    delivered = put_within(target, 1, QueueBudget(cancel, 10.0))

    assert delivered is False
    assert target.empty()


def test_put_or_stall_reports_the_stage_that_stopped_making_progress() -> None:
    """Given a full queue and no cancellation, the stage that stalled is named."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    target.put(1)

    with pytest.raises(PipelineStalled) as exc_info:
        put_or_stall(
            target,
            2,
            QueueBudget(threading.Event(), 0.05),
            PipelineStage.FAST_PATH_HAND_OFF,
        )

    assert exc_info.value.stage is PipelineStage.FAST_PATH_HAND_OFF


def test_put_or_stall_reports_a_cancelled_run_without_naming_a_stage() -> None:
    """Given a cancelled run, the put reports shutdown instead of a stall."""
    target: queue.Queue[int] = queue.Queue(maxsize=1)
    target.put(1)
    cancel = threading.Event()
    cancel.set()

    delivered = put_or_stall(
        target,
        2,
        QueueBudget(cancel, 10.0),
        PipelineStage.FAST_PATH_HAND_OFF,
    )

    assert delivered is False


def test_fast_path_reports_a_stalled_output_hand_off() -> None:
    """Given a blocked writer, the fast path names the output hand-off as the stalled stage."""
    topology = PipelineTopology(num_lbs=1, fps_per_lb=1, queue_size=1)
    queues = PipelineQueues.build(topology)
    context = _context()
    worker = FastPathWorker(0, queues, context)

    queues.fp_queues[0].put(_job())
    queues.output_queue.put(_job().parsed.raw)

    with pytest.raises(PipelineStalled) as exc_info:
        worker.pump()

    assert exc_info.value.stage is PipelineStage.FAST_PATH_HAND_OFF


def test_load_balancer_reports_a_stalled_fast_path_hand_off() -> None:
    """Given a blocked fast path, the load balancer names its hand-off as the stalled stage."""
    topology = PipelineTopology(num_lbs=1, fps_per_lb=1, queue_size=1)
    queues = PipelineQueues.build(topology)
    context = _context()
    worker = LoadBalancerWorker(0, queues, context)

    queues.lb_queues[0].put(_job())
    queues.fp_queues[0].put(_job())

    with pytest.raises(PipelineStalled) as exc_info:
        worker.pump()

    assert exc_info.value.stage is PipelineStage.LOAD_BALANCER_HAND_OFF


def test_fast_path_forwards_a_packet_to_the_output_queue() -> None:
    """Given a writable output queue, the fast path hands the packet over."""
    topology = PipelineTopology(num_lbs=1, fps_per_lb=1, queue_size=2)
    queues = PipelineQueues.build(topology)
    context = _context()
    worker = FastPathWorker(0, queues, context)

    job = _job()
    queues.fp_queues[0].put(job)
    queues.fp_queues[0].put(None)

    worker.pump()

    assert queues.output_queue.get_nowait() is job.parsed.raw
    assert worker.processed == 1


def test_fast_path_skips_dropped_packets() -> None:
    """Given a blocked packet, the fast path never hands it to the writer."""
    topology = PipelineTopology(num_lbs=1, fps_per_lb=1, queue_size=2)
    queues = PipelineQueues.build(topology)
    rules = RuleManager()
    rules.add_ip("192.168.1.10")
    context = WorkerContext(
        rules=rules,
        budget=QueueBudget(threading.Event(), 0.05),
        errors=WorkerErrors(),
    )
    worker = FastPathWorker(0, queues, context)

    queues.fp_queues[0].put(_job())
    queues.fp_queues[0].put(None)

    worker.pump()

    assert queues.output_queue.empty()
    assert worker.processed == 1


def test_get_with_cancel_raises_when_the_run_is_cancelled() -> None:
    """Given a cancelled run, the consumer is told to stop instead of waiting."""
    source: queue.Queue[int] = queue.Queue()
    cancel = threading.Event()
    cancel.set()

    with pytest.raises(PipelineCancelled):
        get_with_cancel(source, cancel)
