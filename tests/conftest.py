"""Shared fixtures for the DPI engine tests."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import pytest

from dpi_engine.models import RawPacket
from dpi_engine.pcap import PcapWriter
from dpi_engine.pipeline import (
    EngineResult,
    MultiThreadedEngine,
    SingleThreadedEngine,
)
from packet_builders import (
    build_dns_flow,
    build_github_flow,
    build_http_flow,
    build_many_flows,
    build_youtube_flow,
    make_raw_arp_packet,
    make_raw_malformed_packet,
)

ENGINE_TIMEOUT_SEC = 15.0


@dataclass(frozen=True, slots=True)
class SampleCapture:
    """A generated capture plus the indices of the packets expected to survive filtering."""

    packets: tuple[RawPacket, ...]
    expected_forwarded_indices: tuple[int, ...]


def write_pcap(pcap_path: Path, packets: list[RawPacket]) -> None:
    """Write packets into a PCAP file."""
    with PcapWriter(pcap_path) as writer:
        for pkt in packets:
            writer.write(pkt)


@pytest.fixture
def build_sample_pcap() -> Callable[[Path], SampleCapture]:
    """Fixture generating a multi-flow capture with ARP and a malformed frame."""

    def _generator(pcap_path: Path) -> SampleCapture:
        packets: list[RawPacket] = []
        packets.extend(build_youtube_flow())
        packets.extend(build_github_flow())
        packets.extend(build_http_flow())
        packets.extend(build_dns_flow())
        packets.append(make_raw_arp_packet(ts_usec=120))
        packets.append(make_raw_malformed_packet(ts_usec=130))
        write_pcap(pcap_path, packets)
        # The YouTube ClientHello and its follow-up packet plus the HTTP Host
        # request are dropped; everything else is forwarded.
        expected = (0, 1, 2, 5, 6, 7, 8, 10, 11, 12)
        return SampleCapture(packets=tuple(packets), expected_forwarded_indices=expected)

    return _generator


@pytest.fixture
def build_ipv4_flows_pcap() -> Callable[[Path], list[RawPacket]]:
    """Fixture generating only the four IPv4 flows, one per routing cell."""

    def _generator(pcap_path: Path) -> list[RawPacket]:
        packets: list[RawPacket] = []
        packets.extend(build_youtube_flow())
        packets.extend(build_github_flow())
        packets.extend(build_http_flow())
        packets.extend(build_dns_flow())
        write_pcap(pcap_path, packets)
        return packets

    return _generator


@pytest.fixture
def build_single_flow_pcap() -> Callable[[Path], list[RawPacket]]:
    """Fixture generating one bidirectional TLS flow only."""

    def _generator(pcap_path: Path) -> list[RawPacket]:
        packets = build_youtube_flow()
        write_pcap(pcap_path, packets)
        return packets

    return _generator


@pytest.fixture
def build_many_flows_pcap() -> Callable[[Path, int], list[RawPacket]]:
    """Fixture generating many independent two packet TCP flows."""

    def _generator(pcap_path: Path, flow_count: int) -> list[RawPacket]:
        packets = build_many_flows(flow_count)
        write_pcap(pcap_path, packets)
        return packets

    return _generator


@pytest.fixture
def run_engine_bounded() -> Callable[
    [SingleThreadedEngine | MultiThreadedEngine, Path, Path],
    EngineResult,
]:
    """Fixture running an engine on a helper thread so a deadlock fails instead of hanging."""

    def _runner(
        engine: SingleThreadedEngine | MultiThreadedEngine,
        input_pcap: Path,
        output_pcap: Path,
        timeout: float = ENGINE_TIMEOUT_SEC,
    ) -> EngineResult:
        outcome: list[EngineResult] = []
        failure: list[BaseException] = []

        def _target() -> None:
            try:
                outcome.append(engine.run(input_pcap, output_pcap))
            except BaseException as exc:  # noqa: BROAD_EXCEPT_OK - thread boundary
                failure.append(exc)

        thread = threading.Thread(target=_target, daemon=True)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            pytest.fail("engine run did not finish within the timeout (deadlock)")
        if failure:
            raise failure[0]
        return outcome[0]

    return _runner
