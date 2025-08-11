"""Shared per-packet inspection, accounting, and routing helpers."""

from __future__ import annotations

import zlib
from dataclasses import dataclass, fields

from dpi_engine.flow_table import FlowTable
from dpi_engine.models import Connection, DPIStats, PacketAction, ParsedPacket
from dpi_engine.parser import PROTO_TCP, PROTO_UDP
from dpi_engine.rules import RuleManager


@dataclass(frozen=True, slots=True)
class RoutedPacket:
    """A parsed packet paired with the routing hash computed once by the reader."""

    parsed: ParsedPacket
    route_hash: int


def routing_hash(parsed: ParsedPacket) -> int:
    """Return the stable routing hash of a packet (flow hash, else payload CRC32)."""
    if parsed.five_tuple is not None:
        canonical, _ = parsed.five_tuple.canonical()
        return canonical.deterministic_hash()
    return zlib.crc32(parsed.raw.data)


def account_packet(stats: DPIStats, parsed: ParsedPacket) -> None:
    """Update the protocol and byte counters for one parsed packet."""
    stats.total_packets += 1
    stats.total_bytes += len(parsed.raw.data)
    if parsed.malformed:
        stats.malformed_packets += 1
    if not parsed.is_ipv4:
        stats.other_packets += 1
    elif parsed.protocol == PROTO_TCP:  # noqa: IF_VARIANT_OK - protocol int dispatch
        stats.tcp_packets += 1
    elif parsed.protocol == PROTO_UDP:
        stats.udp_packets += 1
    else:
        stats.other_packets += 1


def aggregate_stats(parts: list[DPIStats]) -> DPIStats:
    """Sum per-worker counters into one aggregate DPIStats."""
    merged = DPIStats()
    for spec in fields(DPIStats):
        total = sum(int(getattr(part, spec.name)) for part in parts)
        setattr(merged, spec.name, total)
    return merged


class PacketProcessor:
    """Shared inspection core: accounts packets and evaluates flow rules."""

    def __init__(self, rules: RuleManager) -> None:
        self.rules = rules
        self.flow_table = FlowTable()
        self.stats = DPIStats()

    def process(self, parsed: ParsedPacket) -> PacketAction:
        """Account one packet, update flow state, and return the forwarding action."""
        account_packet(self.stats, parsed)
        action, _connection = self.flow_table.process_packet(parsed, self.rules)
        if action == PacketAction.FORWARD:
            self.stats.forwarded_packets += 1
        else:
            self.stats.dropped_packets += 1
        return action

    @property
    def connections(self) -> list[Connection]:
        """Return every bidirectional connection tracked so far."""
        return list(self.flow_table.connections.values())
