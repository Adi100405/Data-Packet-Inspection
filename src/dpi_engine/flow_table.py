"""Stateful bidirectional flow table and per-packet DPI processor."""

from __future__ import annotations

from dpi_engine.inspector import (
    classify_flow,
    extract_dns_query,
    extract_http_host,
    extract_tls_sni,
)
from dpi_engine.models import (
    AppType,
    Connection,
    ConnectionState,
    FiveTuple,
    PacketAction,
    ParsedPacket,
)
from dpi_engine.parser import (
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_RST,
    TCP_SYN,
)
from dpi_engine.rules import RuleManager


class FlowTable:
    """Tracks bidirectional flows and evaluates L7 classification + blocking rules."""

    def __init__(self) -> None:
        self.connections: dict[FiveTuple, Connection] = {}

    def process_packet(
        self,
        parsed: ParsedPacket,
        rules: RuleManager,
    ) -> tuple[PacketAction, Connection | None]:
        """Update flow state for one packet and return (PacketAction, Connection)."""
        if parsed.five_tuple is None:
            return PacketAction.FORWARD, None

        flow_key, is_canonical_dir = parsed.five_tuple.canonical()
        ts_us = parsed.raw.ts_sec * 1_000_000 + parsed.raw.ts_usec
        pkt_bytes = len(parsed.raw.data)

        conn = self.connections.get(flow_key)
        if conn is None:
            conn = Connection(
                flow_key=flow_key,
                initiator_is_canonical=is_canonical_dir,
                first_seen_us=ts_us,
                last_seen_us=ts_us,
            )
            self.connections[flow_key] = conn
        elif ts_us > conn.last_seen_us:
            conn.last_seen_us = ts_us

        if is_canonical_dir == conn.initiator_is_canonical:
            conn.packets_out += 1
            conn.bytes_out += pkt_bytes
        else:
            conn.packets_in += 1
            conn.bytes_in += pkt_bytes

        if parsed.protocol == PROTO_TCP:
            self._update_tcp_flags(conn, parsed.tcp_flags)

        if conn.action == PacketAction.DROP:
            return PacketAction.DROP, conn

        self._inspect_and_classify(conn, parsed)

        reason = rules.match(parsed.src_ip, parsed.dst_ip, conn.app_type, conn.domain)
        if reason is not None:
            conn.state = ConnectionState.BLOCKED
            conn.action = PacketAction.DROP
            conn.block_reason = reason
            return PacketAction.DROP, conn

        if conn.fin_seen or conn.rst_seen:
            conn.state = ConnectionState.CLOSED

        return PacketAction.FORWARD, conn

    @staticmethod
    def _update_tcp_flags(conn: Connection, flags: int) -> None:
        syn = bool(flags & TCP_SYN)
        ack = bool(flags & TCP_ACK)
        if syn and not ack:
            conn.syn_seen = True
        elif syn and ack:
            conn.syn_ack_seen = True
        if flags & TCP_FIN:
            conn.fin_seen = True
        if flags & TCP_RST:
            conn.rst_seen = True

        if conn.state == ConnectionState.NEW and conn.syn_seen and conn.syn_ack_seen:
            conn.state = ConnectionState.ESTABLISHED

    @staticmethod
    def _inspect_and_classify(conn: Connection, parsed: ParsedPacket) -> None:
        tls_seen = False
        http_seen = False

        if conn.domain is None and len(parsed.payload) > 0:
            if parsed.protocol == PROTO_TCP:
                sni = extract_tls_sni(parsed.payload)
                if sni is not None:
                    conn.domain = sni
                    tls_seen = True
                else:
                    host = extract_http_host(parsed.payload)
                    if host is not None:
                        conn.domain = host
                        http_seen = True
            elif parsed.protocol == PROTO_UDP and (
                parsed.src_port == 53 or parsed.dst_port == 53
            ):
                qname = extract_dns_query(parsed.payload)
                if qname is not None:
                    conn.domain = qname

        new_app = classify_flow(
            conn.domain,
            parsed.src_port,
            parsed.dst_port,
            parsed.protocol,
            tls_seen=tls_seen,
            http_seen=http_seen,
        )
        if new_app != AppType.UNKNOWN and (
            conn.app_type == AppType.UNKNOWN or conn.domain is not None
        ):
            conn.app_type = new_app

        if conn.app_type != AppType.UNKNOWN and conn.state in (
            ConnectionState.NEW,
            ConnectionState.ESTABLISHED,
        ):
            conn.state = ConnectionState.CLASSIFIED
