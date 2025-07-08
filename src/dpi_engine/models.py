"""Core data models and enums for the pure-Python DPI engine."""

from __future__ import annotations

import socket
import struct
import zlib
from dataclasses import dataclass, field
from enum import Enum


class AppType(Enum):
    """High-level protocol and application classifications."""

    UNKNOWN = "Unknown"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    TLS = "TLS"
    QUIC = "QUIC"
    GOOGLE = "Google"
    FACEBOOK = "Facebook"
    YOUTUBE = "YouTube"
    TWITTER = "Twitter"
    INSTAGRAM = "Instagram"
    NETFLIX = "Netflix"
    AMAZON = "Amazon"
    MICROSOFT = "Microsoft"
    APPLE = "Apple"
    WHATSAPP = "WhatsApp"
    TELEGRAM = "Telegram"
    TIKTOK = "TikTok"
    SPOTIFY = "Spotify"
    ZOOM = "Zoom"
    DISCORD = "Discord"
    GITHUB = "GitHub"
    CLOUDFLARE = "Cloudflare"

    @classmethod
    def from_name(cls, name: str) -> "AppType":
        """Resolve an AppType case-insensitively by enum member name or display value."""
        normalized = name.strip().lower()
        for member in cls:
            if member.name.lower() == normalized or member.value.lower() == normalized:
                return member
        raise ValueError(f"Unknown application type: {name!r}")


class ConnectionState(Enum):
    """Lifecycle state of a tracked bidirectional flow."""

    NEW = "NEW"
    ESTABLISHED = "ESTABLISHED"
    CLASSIFIED = "CLASSIFIED"
    BLOCKED = "BLOCKED"
    CLOSED = "CLOSED"


class PacketAction(Enum):
    """Forwarding decision for a packet or flow."""

    FORWARD = "FORWARD"
    DROP = "DROP"


@dataclass(frozen=True, slots=True)
class FiveTuple:
    """Network 5-tuple identifying one direction of a flow."""

    src_ip: int
    dst_ip: int
    src_port: int
    dst_port: int
    protocol: int

    def reverse(self) -> "FiveTuple":
        """Return the reverse-direction 5-tuple."""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol,
        )

    def canonical(self) -> tuple["FiveTuple", bool]:
        """Return (direction-normalized 5-tuple, is_forward_orientation)."""
        if (self.src_ip, self.src_port) <= (self.dst_ip, self.dst_port):
            return self, True
        return self.reverse(), False

    def deterministic_hash(self) -> int:
        """Compute a reproducible 32-bit CRC32 hash over the packed 5-tuple."""
        packed = struct.pack(
            "!IIHHB",
            self.src_ip,
            self.dst_ip,
            self.src_port,
            self.dst_port,
            self.protocol,
        )
        return zlib.crc32(packed)

    @staticmethod
    def format_ip(ip_int: int) -> str:
        """Convert a 32-bit unsigned IPv4 integer to dotted-quad notation."""
        return socket.inet_ntoa(struct.pack("!I", ip_int))

    def to_string(self) -> str:
        """Return a human-readable flow tuple representation."""
        proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
        proto = proto_map.get(self.protocol, str(self.protocol))
        return (
            f"{self.format_ip(self.src_ip)}:{self.src_port} -> "
            f"{self.format_ip(self.dst_ip)}:{self.dst_port} ({proto})"
        )


@dataclass(slots=True)
class RawPacket:
    """Raw packet record read from or written to a PCAP file."""

    ts_sec: int
    ts_usec: int
    orig_len: int
    data: bytes


@dataclass(slots=True)
class ParsedPacket:
    """Decoded Layer 2-4 metadata and payload slice for a single packet."""

    packet_id: int
    raw: RawPacket
    ethertype: int = 0
    src_mac: str = ""
    dst_mac: str = ""
    is_ipv4: bool = False
    malformed: bool = False
    src_ip: int = 0
    dst_ip: int = 0
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 0
    tcp_flags: int = 0
    payload: memoryview | bytes = b""
    five_tuple: FiveTuple | None = None


@dataclass(slots=True)
class Connection:
    """State and statistics for a bidirectional network flow."""

    flow_key: FiveTuple
    initiator_is_canonical: bool
    first_seen_us: int
    last_seen_us: int
    state: ConnectionState = ConnectionState.NEW
    app_type: AppType = AppType.UNKNOWN
    domain: str | None = None
    packets_in: int = 0
    packets_out: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    action: PacketAction = PacketAction.FORWARD
    syn_seen: bool = False
    syn_ack_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False
    block_reason: str | None = None


@dataclass(slots=True)
class DPIStats:
    """Aggregate packet and byte counters across an engine run."""

    total_packets: int = 0
    total_bytes: int = 0
    forwarded_packets: int = 0
    dropped_packets: int = 0
    tcp_packets: int = 0
    udp_packets: int = 0
    other_packets: int = 0
    malformed_packets: int = 0


@dataclass(slots=True)
class ThreadStats:
    """Per-worker dispatch and processing counts for multi-threaded runs."""

    lb_dispatched: dict[int, int] = field(default_factory=dict)
    fp_processed: dict[int, int] = field(default_factory=dict)
