"""Generate a deterministic multi-application PCAP for DPI demos and benchmarks.

The capture mixes TLS ClientHello flows (SNI-visible), an HTTP request, DNS
queries, plus a little non-IPv4 and malformed noise so reports exercise every
counter. Every run with the same seed writes byte-identical output.

Usage:
    python scripts/generate_test_pcap.py test_dpi.pcap --flow-repeat 100
"""

from __future__ import annotations

import argparse
import random
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

from dpi_engine.models import RawPacket
from dpi_engine.pcap import PcapWriter

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
PROTO_TCP = 6
PROTO_UDP = 17
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_PSH = 0x08
TCP_ACK = 0x10

_ETH_HEADER = bytes.fromhex("aabbccddeeff001122334455")
_MAC_BROADCAST = b"\xff" * 12
_BASE_TS_US = 1_700_000_000 * 1_000_000

# (SNI hostname, server IPv4, server port) for flows that classify by domain.
_TLS_APPS: tuple[tuple[str, str, int], ...] = (
    ("www.youtube.com", "142.250.185.206", 443),
    ("github.com", "140.82.121.4", 443),
    ("www.netflix.com", "45.57.0.10", 443),
    ("www.instagram.com", "157.240.229.174", 443),
    ("web.whatsapp.com", "157.240.253.53", 443),
    ("zoom.us", "170.114.52.2", 443),
    ("open.spotify.com", "35.186.224.25", 443),
    ("twitter.com", "104.244.42.1", 443),
    ("www.amazon.com", "176.32.98.166", 443),
    ("login.microsoftonline.com", "20.190.151.7", 443),
    ("www.apple.com", "17.253.144.10", 443),
    ("www.tiktok.com", "23.35.198.1", 443),
    ("web.telegram.org", "149.154.167.99", 443),
    ("www.facebook.com", "157.240.22.35", 443),
    ("www.cloudflare.com", "104.16.132.229", 443),
    ("www.google.com", "142.250.72.14", 443),
)
_HTTP_FLOW = ("example.com", "93.184.216.34", 80)
_DNS_FLOW = ("discord.com", "8.8.8.8", 53)


@dataclass(frozen=True, slots=True)
class GeneratedCapture:
    """A generated capture plus the totals printed by the script."""

    packets: int
    flows: int


class _Clock:
    """Monotonic microsecond clock for PCAP timestamps."""

    def __init__(self) -> None:
        self._now_us = _BASE_TS_US

    def tick(self, step_us: int = 1000) -> tuple[int, int]:
        self._now_us += step_us
        return self._now_us // 1_000_000, self._now_us % 1_000_000


def _ip_bytes(address: str) -> bytes:
    return socket.inet_aton(address)


def _tcp_frame(
    clock: _Clock,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: int,
    payload: bytes = b"",
) -> RawPacket:
    """Build one Ethernet/IPv4/TCP frame with a zero checksum (not validated)."""
    tcp_header = struct.pack(
        "!HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 65535, 0, 0
    )
    total_len = 20 + len(tcp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        PROTO_TCP,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    frame = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + ip_header + tcp_header + payload
    ts_sec, ts_usec = clock.tick()
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def _udp_frame(
    clock: _Clock,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
) -> RawPacket:
    """Build one Ethernet/IPv4/UDP frame."""
    udp_header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    total_len = 20 + len(udp_header) + len(payload)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        PROTO_UDP,
        0,
        _ip_bytes(src_ip),
        _ip_bytes(dst_ip),
    )
    frame = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + ip_header + udp_header + payload
    ts_sec, ts_usec = clock.tick()
    return RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=len(frame), data=frame)


def _tls_client_hello(sni: str) -> bytes:
    """Build a minimal TLS ClientHello record that carries one SNI entry."""
    sni_bytes = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0x00, len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    extensions = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    body = (
        struct.pack("!H", 0x0303)
        + b"\x33" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake


def _dns_query(domain: str) -> bytes:
    """Build a single-question DNS standard query."""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")
    )
    return header + qname + b"\x00" + struct.pack("!HH", 1, 1)


def _tls_flow(
    clock: _Clock,
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
    sni: str,
) -> list[RawPacket]:
    """Build a client-initiated TLS flow with a visible SNI."""
    return [
        _tcp_frame(clock, client_ip, server_ip, client_port, server_port, TCP_SYN),
        _tcp_frame(clock, server_ip, client_ip, server_port, client_port, TCP_SYN | TCP_ACK),
        _tcp_frame(clock, client_ip, server_ip, client_port, server_port, TCP_ACK),
        _tcp_frame(
            clock,
            client_ip,
            server_ip,
            client_port,
            server_port,
            TCP_PSH | TCP_ACK,
            _tls_client_hello(sni),
        ),
        _tcp_frame(
            clock,
            server_ip,
            client_ip,
            server_port,
            client_port,
            TCP_PSH | TCP_ACK,
            b"\x17\x03\x03\x00\x10dpi-demo-response",
        ),
    ]


def _http_flow(
    clock: _Clock,
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
    host: str,
) -> list[RawPacket]:
    """Build a client-initiated HTTP/1.1 request flow."""
    request = (
        b"GET / HTTP/1.1\r\nHost: "
        + host.encode("ascii")
        + b"\r\nUser-Agent: dpi-engine-demo\r\n\r\n"
    )
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    return [
        _tcp_frame(clock, client_ip, server_ip, client_port, server_port, TCP_SYN),
        _tcp_frame(clock, server_ip, client_ip, server_port, client_port, TCP_SYN | TCP_ACK),
        _tcp_frame(clock, client_ip, server_ip, client_port, server_port, TCP_ACK),
        _tcp_frame(
            clock,
            client_ip,
            server_ip,
            client_port,
            server_port,
            TCP_PSH | TCP_ACK,
            request,
        ),
        _tcp_frame(
            clock,
            server_ip,
            client_ip,
            server_port,
            client_port,
            TCP_PSH | TCP_ACK,
            response,
        ),
    ]


def _dns_flow(
    clock: _Clock,
    client_ip: str,
    client_port: int,
    server_ip: str,
) -> list[RawPacket]:
    """Build a DNS query and its matching response."""
    query = _dns_query("discord.com")
    response = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0) + b"\x00"
    return [
        _udp_frame(clock, client_ip, server_ip, client_port, 53, query),
        _udp_frame(clock, server_ip, client_ip, 53, client_port, response),
    ]


def _noise_frames(clock: _Clock) -> list[RawPacket]:
    """Build one non-IPv4 ARP frame and one truncated IPv4 frame."""
    arp_sec, arp_usec = clock.tick()
    arp = b"\xff" * 12 + struct.pack("!H", ETHERTYPE_ARP) + b"\x00" * 28
    bad_sec, bad_usec = clock.tick()
    malformed = _ETH_HEADER + struct.pack("!H", ETHERTYPE_IPV4) + b"\x45\x00\x00"
    return [
        RawPacket(ts_sec=arp_sec, ts_usec=arp_usec, orig_len=len(arp), data=arp),
        RawPacket(
            ts_sec=bad_sec,
            ts_usec=bad_usec,
            orig_len=len(malformed),
            data=malformed,
        ),
    ]


def _port_after(port: int) -> int:
    """Advance the ephemeral port counter, wrapping before invalid values."""
    return 33000 if port >= 60000 else port + 1


def build_capture(path: str | Path, flow_repeat: int = 1, seed: int = 42) -> GeneratedCapture:
    """Write a deterministic multi-application capture to ``path``."""
    if flow_repeat < 1:
        raise ValueError(f"flow_repeat must be >= 1 (got {flow_repeat})")

    clock = _Clock()
    next_port = 33000
    packet_count = 0
    flow_count = 0

    with PcapWriter(path) as writer:
        for repeat_index in range(flow_repeat):
            apps = list(_TLS_APPS)
            random.Random(seed + repeat_index).shuffle(apps)
            client_ip = f"192.168.{1 + repeat_index % 4}.{10 + repeat_index % 200}"

            for sni, server_ip, server_port in apps:
                for packet in _tls_flow(
                    clock,
                    client_ip,
                    next_port,
                    server_ip,
                    server_port,
                    sni,
                ):
                    writer.write(packet)
                next_port = _port_after(next_port)
                packet_count += 5
                flow_count += 1

            for packet in _http_flow(
                clock,
                client_ip,
                next_port,
                _HTTP_FLOW[1],
                _HTTP_FLOW[2],
                _HTTP_FLOW[0],
            ):
                writer.write(packet)
            next_port = _port_after(next_port)
            packet_count += 5
            flow_count += 1

            for packet in _dns_flow(clock, client_ip, next_port, _DNS_FLOW[1]):
                writer.write(packet)
            next_port = _port_after(next_port)
            packet_count += 2
            flow_count += 1

            for packet in _noise_frames(clock):
                writer.write(packet)
            packet_count += 2

    return GeneratedCapture(packets=packet_count, flows=flow_count)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser for the generator script."""
    parser = argparse.ArgumentParser(
        prog="generate_test_pcap.py",
        description="Generate a deterministic multi-application DPI test capture.",
    )
    parser.add_argument("output", type=Path, help="PCAP file to write")
    parser.add_argument(
        "--flow-repeat",
        type=int,
        default=1,
        metavar="N",
        help="repeat the 18-flow mix N times with fresh ports (default: 1)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="seed controlling per-repeat flow order (default: 42)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the generator and report the capture totals."""
    args = build_parser().parse_args(argv)
    if args.flow_repeat < 1:
        raise SystemExit(f"error: --flow-repeat must be >= 1 (got {args.flow_repeat})")

    capture = build_capture(args.output, flow_repeat=args.flow_repeat, seed=args.seed)
    print(
        f"Wrote {capture.packets:,} packets across {capture.flows:,} flows "
        f"to {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
