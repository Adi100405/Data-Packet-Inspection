import socket
import struct

from dpi_engine.models import RawPacket
from dpi_engine.parser import (
    ETHERTYPE_IPV4,
    ETHERTYPE_VLAN,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_FIN,
    TCP_PSH,
    TCP_RST,
    TCP_SYN,
    PacketParser,
)


def _eth_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    payload: bytes,
    flags: int = TCP_SYN | TCP_ACK,
    vlan: int | None = None,
    ip_opts: bytes = b"",
    tcp_opts: bytes = b"",
    trail_pad: bytes = b"",
) -> RawPacket:
    ihl = (20 + len(ip_opts)) // 4
    doff = (20 + len(tcp_opts)) // 4
    tcp_hdr = (
        struct.pack("!HHIIBBHHH", sport, dport, 1, 0, doff << 4, flags, 65535, 0, 0)
        + tcp_opts
    )
    total_len = 20 + len(ip_opts) + len(tcp_hdr) + len(payload)
    ip_hdr = (
        struct.pack(
            "!BBHHHBBH4s4s",
            (4 << 4) | ihl,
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
        + ip_opts
    )
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55"
    if vlan is not None:
        eth_hdr += struct.pack("!HHH", ETHERTYPE_VLAN, vlan, ETHERTYPE_IPV4)
    else:
        eth_hdr += struct.pack("!H", ETHERTYPE_IPV4)
    frame = eth_hdr + ip_hdr + tcp_hdr + payload + trail_pad
    return RawPacket(ts_sec=1, ts_usec=0, orig_len=len(frame), data=frame)


def _eth_ipv4_udp(
    src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes
) -> RawPacket:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    total_len = 20 + udp_len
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
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11\x22\x33\x44\x55" + struct.pack(
        "!H", ETHERTYPE_IPV4
    )
    frame = eth_hdr + ip_hdr + udp_hdr + payload
    return RawPacket(ts_sec=2, ts_usec=500, orig_len=len(frame), data=frame)


def test_parser_standard_tcp_and_mac_formatting():
    raw = _eth_ipv4_tcp(
        "192.168.1.2",
        "8.8.8.8",
        54321,
        443,
        b"CLIENTHELLO",
        flags=TCP_PSH | TCP_ACK,
    )
    parsed = PacketParser.parse(1, raw)

    assert parsed.is_ipv4 is True
    assert parsed.malformed is False
    assert parsed.dst_mac == "aa:bb:cc:dd:ee:ff"
    assert parsed.src_mac == "00:11:22:33:44:55"
    assert parsed.protocol == PROTO_TCP
    assert parsed.five_tuple is not None
    assert parsed.five_tuple.src_port == 54321
    assert parsed.five_tuple.dst_port == 443
    assert parsed.tcp_flags == (TCP_PSH | TCP_ACK)
    assert bytes(parsed.payload) == b"CLIENTHELLO"


def test_parser_handles_vlan_options_and_trims_ethernet_padding():
    raw = _eth_ipv4_tcp(
        "10.0.0.5",
        "1.1.1.1",
        12345,
        80,
        b"GET /",
        flags=TCP_SYN | TCP_FIN | TCP_RST,
        vlan=100,
        ip_opts=b"\x01\x01\x01\x01",
        tcp_opts=b"\x02\x04\x05\xb4",
        trail_pad=b"\x00" * 16,
    )
    parsed = PacketParser.parse(2, raw)

    assert parsed.is_ipv4 is True
    assert parsed.malformed is False
    assert parsed.five_tuple is not None
    assert parsed.five_tuple.src_port == 12345
    assert parsed.five_tuple.dst_port == 80
    assert bytes(parsed.payload) == b"GET /"


def test_parser_udp_packet():
    raw = _eth_ipv4_udp("192.168.1.10", "8.8.8.8", 55555, 53, b"\xab\xcddns")
    parsed = PacketParser.parse(3, raw)

    assert parsed.is_ipv4 is True
    assert parsed.malformed is False
    assert parsed.protocol == PROTO_UDP
    assert parsed.tcp_flags == 0
    assert parsed.five_tuple is not None
    assert parsed.five_tuple.src_port == 55555
    assert parsed.five_tuple.dst_port == 53
    assert bytes(parsed.payload) == b"\xab\xcddns"


def test_parser_non_ipv4_and_icmp_pass_through():
    arp = RawPacket(1, 0, 42, b"\xff" * 12 + struct.pack("!H", 0x0806) + b"\x00" * 28)
    p_arp = PacketParser.parse(4, arp)
    assert p_arp.is_ipv4 is False
    assert p_arp.malformed is False
    assert p_arp.five_tuple is None
    assert p_arp.ethertype == 0x0806

    icmp_ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        28,
        1,
        0,
        64,
        1,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    ) + b"\x08\x00\x00\x00\x00\x01\x00\x01"
    icmp_frame = b"\x00" * 12 + struct.pack("!H", ETHERTYPE_IPV4) + icmp_ip
    p_icmp = PacketParser.parse(5, RawPacket(1, 0, len(icmp_frame), icmp_frame))
    assert p_icmp.is_ipv4 is True
    assert p_icmp.malformed is False
    assert p_icmp.protocol == 1
    assert p_icmp.five_tuple is None


def test_parser_malformed_and_truncated_frames_do_not_crash():
    short_eth = RawPacket(1, 0, 10, b"\x00" * 10)
    assert PacketParser.parse(1, short_eth).malformed is True

    trunc_vlan = RawPacket(1, 0, 16, b"\x00" * 12 + struct.pack("!HH", ETHERTYPE_VLAN, 10))
    assert PacketParser.parse(2, trunc_vlan).malformed is True

    trunc_ip = RawPacket(1, 0, 20, b"\x00" * 12 + struct.pack("!H", ETHERTYPE_IPV4) + b"\x45\x00\x00\x28\x00\x01")
    p_ip = PacketParser.parse(3, trunc_ip)
    assert p_ip.malformed is True and p_ip.five_tuple is None

    bad_ihl = RawPacket(
        1,
        0,
        34,
        b"\x00" * 12
        + struct.pack("!H", ETHERTYPE_IPV4)
        + struct.pack("!BBHHHBBH4s4s", 0x43, 0, 20, 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"),
    )
    assert PacketParser.parse(4, bad_ihl).malformed is True

    trunc_tcp = RawPacket(
        1,
        0,
        40,
        b"\x00" * 12
        + struct.pack("!H", ETHERTYPE_IPV4)
        + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 26, 1, 0, 64, 6, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        + b"\x01\x02\x03\x04\x05\x06",
    )
    p_tcp = PacketParser.parse(5, trunc_tcp)
    assert p_tcp.malformed is True and p_tcp.five_tuple is None

    trunc_udp = RawPacket(
        1,
        0,
        38,
        b"\x00" * 12
        + struct.pack("!H", ETHERTYPE_IPV4)
        + struct.pack("!BBHHHBBH4s4s", 0x45, 0, 24, 1, 0, 64, 17, 0, b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02")
        + b"\x01\x02\x03\x04",
    )
    p_udp = PacketParser.parse(6, trunc_udp)
    assert p_udp.malformed is True and p_udp.five_tuple is None
