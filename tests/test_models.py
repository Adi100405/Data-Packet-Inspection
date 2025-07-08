import socket
import struct

from dpi_engine.models import (
    AppType,
    Connection,
    ConnectionState,
    DPIStats,
    FiveTuple,
    PacketAction,
    ParsedPacket,
    RawPacket,
    ThreadStats,
)


def _ip(addr: str) -> int:
    return struct.unpack("!I", socket.inet_aton(addr))[0]


def test_five_tuple_canonical_bidirectional_and_deterministic_hash():
    fwd = FiveTuple(_ip("192.168.1.10"), _ip("142.250.185.206"), 54321, 443, 6)
    rev = FiveTuple(_ip("142.250.185.206"), _ip("192.168.1.10"), 443, 54321, 6)

    c_fwd, is_fwd = fwd.canonical()
    c_rev, is_rev = rev.canonical()

    assert c_fwd == c_rev
    assert is_fwd is not is_rev
    assert c_fwd.deterministic_hash() == c_rev.deterministic_hash()
    assert fwd.reverse() == rev
    assert FiveTuple.format_ip(fwd.src_ip) == "192.168.1.10"
    assert "192.168.1.10:54321 -> 142.250.185.206:443 (TCP)" == fwd.to_string()


def test_five_tuple_canonical_tie_breaks_equal_ips_by_port():
    a = FiveTuple(_ip("127.0.0.1"), _ip("127.0.0.1"), 50000, 443, 6)
    b = FiveTuple(_ip("127.0.0.1"), _ip("127.0.0.1"), 443, 50000, 6)

    ca, is_fwd_a = a.canonical()
    cb, is_fwd_b = b.canonical()

    assert ca == cb
    assert ca.src_port == 443
    assert ca.dst_port == 50000
    assert is_fwd_a is False
    assert is_fwd_b is True


def test_enums_and_connection_defaults():
    assert AppType.YOUTUBE.value == "YouTube"
    assert AppType.UNKNOWN.value == "Unknown"
    assert ConnectionState.NEW.name == "NEW"
    assert PacketAction.FORWARD.name == "FORWARD"

    raw = RawPacket(ts_sec=1, ts_usec=2, orig_len=64, data=b"\x00" * 64)
    pkt = ParsedPacket(packet_id=1, raw=raw)
    assert pkt.is_ipv4 is False
    assert pkt.malformed is False
    assert pkt.five_tuple is None

    conn = Connection(
        flow_key=FiveTuple(_ip("10.0.0.1"), _ip("1.1.1.1"), 1234, 443, 6),
        initiator_is_canonical=True,
        first_seen_us=1_000_000,
        last_seen_us=1_000_000,
    )
    assert conn.state == ConnectionState.NEW
    assert conn.app_type == AppType.UNKNOWN
    assert conn.action == PacketAction.FORWARD
    assert conn.packets_in == 0
    assert conn.packets_out == 0

    stats = DPIStats()
    tstats = ThreadStats()
    assert stats.total_packets == 0
    assert tstats.lb_dispatched == {}
    assert tstats.fp_processed == {}
