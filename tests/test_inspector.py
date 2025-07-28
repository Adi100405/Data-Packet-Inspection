import struct

from dpi_engine.inspector import (
    classify_flow,
    extract_dns_query,
    extract_http_host,
    extract_tls_sni,
)
from dpi_engine.models import AppType
from dpi_engine.parser import PROTO_TCP, PROTO_UDP


def _build_tls_client_hello(sni: str | None) -> bytes:
    extensions = b""
    if sni is not None:
        sni_bytes = sni.encode("ascii")
        sni_entry = struct.pack("!BH", 0x00, len(sni_bytes)) + sni_bytes
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        extensions += struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    # Add a dummy ALPN/supported_versions-like extension before/after
    extensions += struct.pack("!HH", 0x0017, 0)

    body = (
        struct.pack("!H", 0x0303)  # Client version TLS 1.2
        + (b"\x11" * 32)  # Random
        + b"\x00"  # Session ID length = 0
        + struct.pack("!HH", 2, 0x1301)  # 1 cipher suite
        + b"\x01\x00"  # 1 compression method (null)
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = struct.pack("!B", 0x01) + len(body).to_bytes(3, "big") + body
    record = struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake
    return record


def _build_dns_query(domain: str, qr: int = 0) -> bytes:
    flags = (qr << 15) | 0x0100
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in domain.split(".")
    ) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def test_extract_tls_sni_valid_missing_and_truncated():
    hello = _build_tls_client_hello("www.YouTube.com")
    assert extract_tls_sni(memoryview(hello)) == "www.youtube.com"

    no_sni = _build_tls_client_hello(None)
    assert extract_tls_sni(no_sni) is None

    # Truncated mid-extension must return None safely
    assert extract_tls_sni(hello[:50]) is None
    assert extract_tls_sni(b"\x17\x03\x03\x00\x10" + b"\x00" * 16) is None


def test_extract_http_host_parses_and_strips_port():
    req = b"GET /index.html HTTP/1.1\r\nhost: API.GitHub.com:8443\r\nUser-Agent: test\r\n\r\n"
    assert extract_http_host(memoryview(req)) == "api.github.com"

    connect_req = b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com:443\r\n\r\n"
    assert extract_http_host(connect_req) == "discord.com"

    not_http = b"\x16\x03\x01\x00\x05hello"
    assert extract_http_host(not_http) is None


def test_extract_dns_query_valid_response_and_malformed_qname():
    q = _build_dns_query("Video.Netflix.com")
    assert extract_dns_query(memoryview(q)) == "video.netflix.com"

    resp = _build_dns_query("video.netflix.com", qr=1)
    assert extract_dns_query(resp) is None

    # Pointer compression 0xC0 in QNAME or truncated label length must return None cleanly
    bad_ptr = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    assert extract_dns_query(bad_ptr) is None

    bad_len = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x3fshort"
    assert extract_dns_query(bad_len) is None


def test_classify_flow_domains_and_port_fallbacks():
    assert classify_flow("www.youtube.com", 54321, 443, PROTO_TCP, tls_seen=True) == AppType.YOUTUBE
    assert classify_flow("r1---sn.googlevideo.com", 54321, 443, PROTO_TCP) == AppType.YOUTUBE
    assert classify_flow("clients4.google.com", 54321, 443, PROTO_TCP) == AppType.GOOGLE
    assert classify_flow("static.xx.fbcdn.net", 54321, 443, PROTO_TCP) == AppType.FACEBOOK
    assert classify_flow("api.github.com", 54321, 443, PROTO_TCP) == AppType.GITHUB
    assert classify_flow("gateway.discord.gg", 54321, 443, PROTO_TCP) == AppType.DISCORD

    assert classify_flow(None, 55555, 53, PROTO_UDP) == AppType.DNS
    assert classify_flow(None, 55555, 443, PROTO_UDP) == AppType.QUIC
    assert classify_flow(None, 55555, 443, PROTO_TCP, tls_seen=True) == AppType.HTTPS
    assert classify_flow(None, 55555, 8443, PROTO_TCP, tls_seen=True) == AppType.TLS
    assert classify_flow(None, 55555, 8080, PROTO_TCP, http_seen=True) == AppType.HTTP
    assert classify_flow(None, 55555, 9000, PROTO_TCP) == AppType.UNKNOWN
