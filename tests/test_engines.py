"""Tests for single-threaded and multi-threaded DPI pipeline engines."""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict
from pathlib import Path

import pytest

from dpi_engine.models import (
    AppType,
    Connection,
    ConnectionState,
    PacketAction,
)
from dpi_engine.pcap import PcapReader, PcapWriter
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
    SingleThreadedEngine,
)
from dpi_engine.rules import RuleManager
from packet_builders import per_flow_payloads


def _connection_facts(
    conn: Connection,
) -> tuple[
    ConnectionState,
    PacketAction,
    AppType,
    str | None,
    int,
    int,
    int,
    int,
    bool,
    bool,
    bool,
    bool,
    str | None,
]:
    """Return the observable state of a connection for cross-engine comparison."""
    return (
        conn.state,
        conn.action,
        conn.app_type,
        conn.domain,
        conn.packets_in,
        conn.packets_out,
        conn.bytes_in,
        conn.bytes_out,
        conn.syn_seen,
        conn.syn_ack_seen,
        conn.fin_seen,
        conn.rst_seen,
        conn.block_reason,
    )


def test_single_and_multi_threaded_parity(tmp_path: Path, build_sample_pcap) -> None:
    """Given one multi-flow capture, single and multi-threaded runs agree on every observable."""
    in_pcap = tmp_path / "input.pcap"
    out_single = tmp_path / "out_single.pcap"
    out_mt = tmp_path / "out_mt.pcap"

    capture = build_sample_pcap(in_pcap)
    assert len(capture.packets) == 13

    rules = RuleManager()
    rules.add_app("YouTube")
    rules.add_domain("example.com")

    res_st = SingleThreadedEngine(rules=rules).run(in_pcap, out_single)
    res_mt = MultiThreadedEngine(
        rules=rules,
        num_lbs=2,
        fps_per_lb=2,
        queue_size=128,
    ).run(in_pcap, out_mt)

    assert res_st.mode == "single"
    assert res_mt.mode == "multi-threaded"

    # Every counter agrees between the two engines.
    assert asdict(res_st.stats) == asdict(res_mt.stats)
    assert res_st.stats.total_packets == 13
    assert res_st.stats.forwarded_packets == 10
    assert res_st.stats.dropped_packets == 3
    assert res_st.stats.tcp_packets == 10
    assert res_st.stats.udp_packets == 1
    assert res_st.stats.other_packets == 2
    assert res_st.stats.malformed_packets == 1
    assert res_st.stats.total_bytes == sum(len(pkt.data) for pkt in capture.packets)

    # Flow state agrees, and the two blocked flows are blocked for the expected reason.
    st_connections = {c.flow_key: _connection_facts(c) for c in res_st.connections}
    mt_connections = {c.flow_key: _connection_facts(c) for c in res_mt.connections}
    assert st_connections == mt_connections
    assert len(st_connections) == 4

    blocked = [c for c in res_st.connections if c.action == PacketAction.DROP]
    assert len(blocked) == 2
    assert all(c.state == ConnectionState.BLOCKED for c in blocked)
    assert {c.block_reason for c in blocked} == {"app:YouTube", "domain:example.com"}

    apps_st = Counter(c.app_type for c in res_st.connections)
    apps_mt = Counter(c.app_type for c in res_mt.connections)
    assert apps_st == apps_mt
    assert apps_st[AppType.YOUTUBE] == 1
    assert apps_st[AppType.GITHUB] == 1
    assert apps_st[AppType.DISCORD] == 1
    assert apps_st[AppType.HTTP] == 1

    # Forwarded packets agree as a multiset and per flow sequence.
    with PcapReader(out_single) as reader:
        st_packets = list(reader)
    with PcapReader(out_mt) as reader:
        mt_packets = list(reader)

    assert len(st_packets) == 10
    assert len(mt_packets) == 10
    assert Counter(p.data for p in st_packets) == Counter(p.data for p in mt_packets)
    assert per_flow_payloads(st_packets) == per_flow_payloads(mt_packets)

    # Single-threaded mode keeps strict global capture order.
    expected_forwarded = [capture.packets[i].data for i in capture.expected_forwarded_indices]
    assert [p.data for p in st_packets] == expected_forwarded

    assert sum(res_mt.thread_stats.lb_dispatched.values()) == 13
    assert sum(res_mt.thread_stats.fp_processed.values()) == 13


def test_multi_threaded_engine_routes_each_flow_to_its_own_fast_path(
    tmp_path: Path,
    build_ipv4_flows_pcap,
) -> None:
    """Given four flows placed in distinct routing cells, each cell owns exactly its flow."""
    in_pcap = tmp_path / "flows.pcap"
    out_pcap = tmp_path / "out.pcap"

    packets = build_ipv4_flows_pcap(in_pcap)
    assert len(packets) == 11

    result = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=8,
    ).run(in_pcap, out_pcap)

    assert result.thread_stats.lb_dispatched == {0: 8, 1: 3}
    assert result.thread_stats.fp_processed == {0: 5, 1: 3, 2: 2, 3: 1}


def test_multi_threaded_engine_keeps_one_flow_on_one_fast_path(
    tmp_path: Path,
    build_single_flow_pcap,
) -> None:
    """Given a single flow, exactly one fast path handles every packet of it."""
    in_pcap = tmp_path / "single.pcap"
    out_pcap = tmp_path / "out.pcap"

    packets = build_single_flow_pcap(in_pcap)
    assert len(packets) == 5

    result = MultiThreadedEngine(
        RuleManager(),
        num_lbs=2,
        fps_per_lb=2,
        queue_size=8,
    ).run(in_pcap, out_pcap)

    processed = result.thread_stats.fp_processed
    assert sorted(processed.values()) == [0, 0, 0, 5]
    assert sum(processed.values()) == 5


def test_multi_threaded_engine_preserves_all_packets_under_backpressure(
    tmp_path: Path,
    build_sample_pcap,
) -> None:
    """Given a one slot queue, every packet is still processed exactly once."""
    in_pcap = tmp_path / "input.pcap"
    out_pcap = tmp_path / "out.pcap"

    capture = build_sample_pcap(in_pcap)

    rules = RuleManager()
    rules.add_app("YouTube")
    rules.add_domain("example.com")

    result = MultiThreadedEngine(
        rules,
        num_lbs=2,
        fps_per_lb=2,
        queue_size=1,
    ).run(in_pcap, out_pcap)

    assert result.stats.total_packets == len(capture.packets)
    assert result.stats.forwarded_packets + result.stats.dropped_packets == len(
        capture.packets
    )

    with PcapReader(out_pcap) as reader:
        forwarded = list(reader)
    assert len(forwarded) == result.stats.forwarded_packets
    assert Counter(p.data for p in forwarded) == Counter(
        capture.packets[i].data for i in capture.expected_forwarded_indices
    )


@pytest.mark.parametrize("queue_size", [0, -1])
def test_multi_threaded_engine_rejects_non_positive_queue_size(queue_size: int) -> None:
    """Given an unbounded queue request, the engine refuses to start."""
    with pytest.raises(ValueError, match="queue_size"):
        MultiThreadedEngine(RuleManager(), queue_size=queue_size)


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"num_lbs": 0}, "num_lbs"),
        ({"fps_per_lb": 0}, "fps_per_lb"),
        ({"num_lbs": -1}, "num_lbs"),
        ({"fps_per_lb": -1}, "fps_per_lb"),
    ],
)
def test_multi_threaded_engine_rejects_invalid_worker_counts(
    kwargs: dict[str, int],
    message: str,
) -> None:
    """Given an impossible worker count, the engine refuses to start."""
    with pytest.raises(ValueError, match=message):
        MultiThreadedEngine(RuleManager(), **kwargs)


def test_engines_empty_pcap(tmp_path: Path) -> None:
    """Given a capture without packets, both engines finish and write readable outputs."""
    empty_in = tmp_path / "empty_in.pcap"
    out_st = tmp_path / "empty_out_st.pcap"
    out_mt = tmp_path / "empty_out_mt.pcap"

    with PcapWriter(empty_in):
        pass

    rules = RuleManager()
    res_st = SingleThreadedEngine(rules).run(empty_in, out_st)
    assert res_st.stats.total_packets == 0
    assert res_st.stats.forwarded_packets == 0

    res_mt = MultiThreadedEngine(rules, num_lbs=2, fps_per_lb=2).run(empty_in, out_mt)
    assert res_mt.stats.total_packets == 0
    assert res_mt.stats.forwarded_packets == 0
    assert len(res_mt.connections) == 0

    with PcapReader(out_st) as reader:
        assert list(reader) == []
    with PcapReader(out_mt) as reader:
        assert list(reader) == []


def test_multi_threaded_engine_handles_missing_file_cleanly(tmp_path: Path) -> None:
    """Given a missing capture, the engine raises instead of hanging."""
    missing_in = tmp_path / "non_existent.pcap"
    out_path = tmp_path / "output.pcap"

    engine = MultiThreadedEngine(RuleManager(), num_lbs=1, fps_per_lb=1)

    with pytest.raises((FileNotFoundError, OSError)):
        engine.run(missing_in, out_path)

