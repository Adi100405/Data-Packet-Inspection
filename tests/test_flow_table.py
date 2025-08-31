"""Tests for bidirectional flow tracking and per-flow DPI decisions."""

from __future__ import annotations

import socket
import struct

from dpi_engine.flow_table import FlowTable
from dpi_engine.models import AppType, ConnectionState, PacketAction, ParsedPacket, RawPacket
from dpi_engine.parser import PROTO_TCP, PROTO_UDP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, PacketParser
from dpi_engine.rules import RuleManager


def _tcp_pkt(
    pid: int,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int,
    payload: bytes = b"",
    ts_sec: int = 100,
) -> ParsedPacket:
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        pid,
        0,
        64,
        PROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    frame = b"\x00" * 12 + struct.pack("!H", 0x0800) + ip_hdr + tcp_hdr + payload
    return PacketParser.parse(pid, RawPacket(ts_sec, pid * 10, len(frame), frame))


def _udp_pkt(pid: int, src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> ParsedPacket:
    udp_hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(udp_hdr) + len(payload),
        pid,
        0,
        64,
        PROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    frame = b"\x00" * 12 + struct.pack("!H", 0x0800) + ip_hdr + udp_hdr + payload
    return PacketParser.parse(pid, RawPacket(200, pid * 10, len(frame), frame))


def _tls_client_hello(sni: str) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    extensions = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x22" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(hs)) + hs


def _dns_query(domain: str) -> bytes:
    header = struct.pack("!HHHHHH", 0x1111, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def test_bidirectional_flow_tracking_and_flow_level_blocking() -> None:
    table = FlowTable()
    rules = RuleManager()
    rules.add_app("YouTube")

    client = "192.168.1.10"
    server = "142.250.185.206"

    # 1. SYN (client -> server) -> FORWARD
    a1, c1 = table.process_packet(_tcp_pkt(1, client, server, 54321, 443, TCP_SYN), rules)
    # 2. SYN-ACK (server -> client) -> same flow, FORWARD
    a2, c2 = table.process_packet(_tcp_pkt(2, server, client, 443, 54321, TCP_SYN | TCP_ACK), rules)
    assert a1 == PacketAction.FORWARD
    assert a2 == PacketAction.FORWARD
    assert c1 is c2
    assert c1 is not None
    assert c1.syn_seen and c1.syn_ack_seen
    assert c1.packets_out == 1 and c1.packets_in == 1

    # 3. TLS Client Hello (YouTube) -> classified, blocked, dropped
    a3, c3 = table.process_packet(
        _tcp_pkt(3, client, server, 54321, 443, TCP_PSH | TCP_ACK, _tls_client_hello("www.youtube.com")),
        rules,
    )
    # 4. Subsequent server data packet -> already blocked, dropped immediately
    a4, c4 = table.process_packet(
        _tcp_pkt(4, server, client, 443, 54321, TCP_PSH | TCP_ACK, b"\x17\x03\x03\x00\x05abcde"),
        rules,
    )
    assert a3 == PacketAction.DROP
    assert a4 == PacketAction.DROP
    assert c3 is c1 and c4 is c1
    assert c1.app_type == AppType.YOUTUBE
    assert c1.domain == "www.youtube.com"
    assert c1.state == ConnectionState.BLOCKED
    assert c1.packets_out == 2 and c1.packets_in == 2
    assert len(table.connections) == 1


def test_dns_domain_blocking_and_unblocked_tcp_close() -> None:
    table = FlowTable()
    rules = RuleManager()
    rules.add_domain("tiktok")

    a_dns, c_dns = table.process_packet(
        _udp_pkt(1, "192.168.1.10", "8.8.8.8", 55555, 53, _dns_query("api.tiktok.com")),
        rules,
    )
    assert a_dns == PacketAction.DROP
    assert c_dns is not None
    assert c_dns.app_type == AppType.TIKTOK
    assert c_dns.domain == "api.tiktok.com"

    # Unblocked HTTP flow closes cleanly on FIN
    a_syn, c_http = table.process_packet(_tcp_pkt(2, "192.168.1.10", "93.184.216.34", 40000, 80, TCP_SYN), rules)
    a_fin, _ = table.process_packet(_tcp_pkt(3, "192.168.1.10", "93.184.216.34", 40000, 80, TCP_FIN | TCP_ACK), rules)
    assert a_syn == PacketAction.FORWARD and a_fin == PacketAction.FORWARD
    assert c_http is not None and c_http.fin_seen and c_http.state == ConnectionState.CLOSED
