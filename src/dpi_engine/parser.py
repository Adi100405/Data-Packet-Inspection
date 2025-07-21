"""Layer 2-4 binary packet parser using stdlib struct."""

from __future__ import annotations

import struct

from dpi_engine.models import FiveTuple, ParsedPacket, RawPacket

ETH_HEADER_SIZE = 14
VLAN_TAG_SIZE = 4
IPV4_MIN_HEADER_SIZE = 20
TCP_MIN_HEADER_SIZE = 20
UDP_HEADER_SIZE = 8

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_VLAN = 0x8100

PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

_ETH_STRUCT = struct.Struct("!6s6sH")
_IPV4_STRUCT = struct.Struct("!BBHHHBBHII")
_TCP_PREFIX_STRUCT = struct.Struct("!HHIIBB")
_UDP_STRUCT = struct.Struct("!HHHH")


class PacketParser:
    """Stateless binary parser for Ethernet II, 802.1Q VLAN, IPv4, TCP, and UDP."""

    @staticmethod
    def parse(packet_id: int, raw: RawPacket) -> ParsedPacket:
        """Decode Layer 2-4 headers from a RawPacket without raising on malformed data."""
        data = raw.data
        pkt = ParsedPacket(packet_id=packet_id, raw=raw)

        if len(data) < ETH_HEADER_SIZE:
            pkt.malformed = True
            return pkt

        dst_mac, src_mac, ethertype = _ETH_STRUCT.unpack_from(data, 0)
        pkt.dst_mac = dst_mac.hex(":")
        pkt.src_mac = src_mac.hex(":")
        offset = ETH_HEADER_SIZE

        if ethertype == ETHERTYPE_VLAN:
            if len(data) < offset + VLAN_TAG_SIZE:
                pkt.ethertype = ethertype
                pkt.malformed = True
                return pkt
            ethertype = struct.unpack_from("!H", data, offset + 2)[0]
            offset += VLAN_TAG_SIZE

        pkt.ethertype = ethertype
        if ethertype != ETHERTYPE_IPV4:
            return pkt

        pkt.is_ipv4 = True
        if len(data) < offset + IPV4_MIN_HEADER_SIZE:
            pkt.malformed = True
            return pkt

        ver_ihl, _tos, total_length, _ident, _flags_frag, _ttl, protocol, _csum, src_ip, dst_ip = (
            _IPV4_STRUCT.unpack_from(data, offset)
        )
        version = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4

        if version != 4 or ihl < IPV4_MIN_HEADER_SIZE or total_length < ihl:
            pkt.malformed = True
            return pkt
        if len(data) < offset + ihl:
            pkt.malformed = True
            return pkt

        pkt.src_ip = src_ip
        pkt.dst_ip = dst_ip
        pkt.protocol = protocol

        ip_end = min(len(data), offset + total_length)
        transport_offset = offset + ihl

        if protocol == PROTO_TCP:
            if ip_end < transport_offset + TCP_MIN_HEADER_SIZE:
                pkt.malformed = True
                return pkt
            src_port, dst_port, _seq, _ack, data_off_byte, tcp_flags = (
                _TCP_PREFIX_STRUCT.unpack_from(data, transport_offset)
            )
            tcp_hdr_len = (data_off_byte >> 4) * 4
            if tcp_hdr_len < TCP_MIN_HEADER_SIZE or ip_end < transport_offset + tcp_hdr_len:
                pkt.malformed = True
                return pkt
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            pkt.tcp_flags = tcp_flags
            pkt.payload = memoryview(data)[transport_offset + tcp_hdr_len : ip_end]
            pkt.five_tuple = FiveTuple(src_ip, dst_ip, src_port, dst_port, PROTO_TCP)
            return pkt

        if protocol == PROTO_UDP:
            if ip_end < transport_offset + UDP_HEADER_SIZE:
                pkt.malformed = True
                return pkt
            src_port, dst_port, udp_len, _udp_csum = _UDP_STRUCT.unpack_from(
                data, transport_offset
            )
            if udp_len < UDP_HEADER_SIZE:
                pkt.malformed = True
                return pkt
            udp_end = min(ip_end, transport_offset + udp_len)
            pkt.src_port = src_port
            pkt.dst_port = dst_port
            pkt.payload = memoryview(data)[transport_offset + UDP_HEADER_SIZE : udp_end]
            pkt.five_tuple = FiveTuple(src_ip, dst_ip, src_port, dst_port, PROTO_UDP)
            return pkt

        pkt.payload = memoryview(data)[transport_offset:ip_end]
        return pkt
