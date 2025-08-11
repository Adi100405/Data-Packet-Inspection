"""Binary packet builders shared by the DPI engine tests."""

from __future__ import annotations

import socket
import struct

from dpi_engine.models import FiveTuple, RawPacket
from dpi_engine.parser import (
    ETHERTYPE_IPV4,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_SYN,
    PacketParser,
)

# Client ports are chosen so that every IPv4 flow lands on a different
# (load balancer, fast path) cell for the 2x2 topology used by the engine tests:
#   YouTube -> LB 0 / FP 0, GitHub -> LB 0 / FP 1,
#   HTTP     -> LB 1 / FP 2, DNS    -> LB 1 / FP 3.
YOUTUBE_FLOW = ("192.168.1.10", 40000, "142.250.185.206", 443)
GITHUB_FLOW = ("192.168.1.12", 40002, "140.82.121.4", 443)
HTTP_FLOW = ("192.168.1.11", 40001, "93.184.216.34", 80)
DNS_FLOW = ("192.168.1.13", 40000, "8.8.8.8", 53)

_ETH_HEADER = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55"


def make_raw_tcp_packet(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int,
    payload: bytes = b"",
    ts_sec: int = 1000,
    ts_usec: int = 0,
) -> RawPacket:
    """Build one Ethernet/IPv4/TCP frame."""
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        PROTO_TCP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    frame = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + ip_hdr + tcp_hdr + payload
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def make_raw_udp_packet(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    ts_sec: int = 1000,
    ts_usec: int = 0,
) -> RawPacket:
    """Build one Ethernet/IPv4/UDP frame."""
    udp_hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total_len = 20 + len(udp_hdr) + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        PROTO_UDP,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    frame = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + ip_hdr + udp_hdr + payload
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def make_tls_client_hello(sni: str) -> bytes:
    """Build a TLS ClientHello record carrying one server name."""
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    extensions = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        struct.pack("!H", 0x0303)
        + (b"\x33" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake


def make_dns_query(domain: str) -> bytes:
    """Build a DNS query message for one domain name."""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def make_raw_arp_packet(ts_sec: int = 1000, ts_usec: int = 0) -> RawPacket:
    """Build one non IPv4 ARP frame."""
    frame = b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def make_raw_malformed_packet(ts_sec: int = 1000, ts_usec: int = 0) -> RawPacket:
    """Build a frame that announces IPv4 but stops in the middle of the IP header."""
    frame = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + b"\x45\x00\x00"
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def build_youtube_flow() -> list[RawPacket]:
    """Build the five packet YouTube TLS flow (the ClientHello blocks the flow)."""
    client, cport, server, sport = YOUTUBE_FLOW
    return [
        make_raw_tcp_packet(client, server, cport, sport, TCP_SYN, ts_usec=10),
        make_raw_tcp_packet(server, client, sport, cport, TCP_SYN | TCP_ACK, ts_usec=20),
        make_raw_tcp_packet(client, server, cport, sport, TCP_ACK, ts_usec=30),
        make_raw_tcp_packet(
            client,
            server,
            cport,
            sport,
            TCP_PSH | TCP_ACK,
            make_tls_client_hello("www.youtube.com"),
            ts_usec=40,
        ),
        make_raw_tcp_packet(
            server,
            client,
            sport,
            cport,
            TCP_PSH | TCP_ACK,
            b"\x17\x03\x03\x00\x10resp",
            ts_usec=50,
        ),
    ]


def build_github_flow() -> list[RawPacket]:
    """Build the three packet GitHub TLS flow."""
    client, cport, server, sport = GITHUB_FLOW
    return [
        make_raw_tcp_packet(client, server, cport, sport, TCP_SYN, ts_usec=60),
        make_raw_tcp_packet(server, client, sport, cport, TCP_SYN | TCP_ACK, ts_usec=70),
        make_raw_tcp_packet(
            client,
            server,
            cport,
            sport,
            TCP_PSH | TCP_ACK,
            make_tls_client_hello("github.com"),
            ts_usec=80,
        ),
    ]


def build_http_flow() -> list[RawPacket]:
    """Build the two packet HTTP flow (the Host header blocks the flow)."""
    client, cport, server, sport = HTTP_FLOW
    return [
        make_raw_tcp_packet(client, server, cport, sport, TCP_SYN, ts_usec=90),
        make_raw_tcp_packet(
            client,
            server,
            cport,
            sport,
            TCP_PSH | TCP_ACK,
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
            ts_usec=100,
        ),
    ]


def build_dns_flow() -> list[RawPacket]:
    """Build the single packet DNS query flow."""
    client, cport, server, sport = DNS_FLOW
    return [
        make_raw_udp_packet(
            client,
            server,
            cport,
            sport,
            make_dns_query("discord.com"),
            ts_usec=110,
        )
    ]


def build_many_flows(flow_count: int) -> list[RawPacket]:
    """Build many independent two packet TCP flows for backpressure testing."""
    packets: list[RawPacket] = []
    for index in range(flow_count):
        client = f"10.{index // 256}.{index % 256}.1"
        port = 20000 + index
        packets.append(
            make_raw_tcp_packet(client, "93.184.216.34", port, 80, TCP_SYN, ts_usec=index * 10)
        )
        packets.append(
            make_raw_tcp_packet(
                "93.184.216.34",
                client,
                80,
                port,
                TCP_SYN | TCP_ACK,
                ts_usec=index * 10 + 5,
            )
        )
    return packets


def per_flow_payloads(packets: list[RawPacket]) -> dict[FiveTuple, list[bytes]]:
    """Group packet payloads by canonical flow key, preserving arrival order."""
    flows: dict[FiveTuple, list[bytes]] = {}
    for index, raw in enumerate(packets):
        parsed = PacketParser.parse(index, raw)
        if parsed.five_tuple is not None:
            canonical, _ = parsed.five_tuple.canonical()
            flows.setdefault(canonical, []).append(raw.data)
    return flows
