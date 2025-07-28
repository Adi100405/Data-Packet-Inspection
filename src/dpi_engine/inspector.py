"""Layer 7 protocol inspectors (TLS SNI, HTTP Host, DNS Query) and app classifier."""

from __future__ import annotations

import struct

from dpi_engine.models import AppType
from dpi_engine.parser import PROTO_TCP, PROTO_UDP

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)

# Ordered so specific Google/Meta properties match before broader parent domains.
_DOMAIN_APP_PATTERNS: tuple[tuple[tuple[str, ...], AppType], ...] = (
    (("youtube", "googlevideo", "youtu.be", "ytimg"), AppType.YOUTUBE),
    (("instagram", "cdninstagram"), AppType.INSTAGRAM),
    (("whatsapp",), AppType.WHATSAPP),
    (("facebook", "fbcdn", "fb.com"), AppType.FACEBOOK),
    (("twitter", "twimg", "x.com"), AppType.TWITTER),
    (("netflix", "nflxvideo", "nflximg"), AppType.NETFLIX),
    (("amazon", "amazonaws", "aws."), AppType.AMAZON),
    (("microsoft", "live.com", "office.com", "azure", "msn.com"), AppType.MICROSOFT),
    (("apple", "icloud", "mzstatic"), AppType.APPLE),
    (("telegram", "t.me"), AppType.TELEGRAM),
    (("tiktok", "tiktokv", "byteoversea", "musically"), AppType.TIKTOK),
    (("spotify", "scdn.co"), AppType.SPOTIFY),
    (("zoom.us", "zoom"), AppType.ZOOM),
    (("discord", "discordapp"), AppType.DISCORD),
    (("github", "githubusercontent"), AppType.GITHUB),
    (("cloudflare", "cloudflare-dns"), AppType.CLOUDFLARE),
    (("google", "gstatic", "googleapis", "1e100.net"), AppType.GOOGLE),
)


def extract_tls_sni(payload: bytes | memoryview) -> str | None:
    """Extract the SNI hostname from a TLS Client Hello packet, or None."""
    buf = memoryview(payload)
    n = len(buf)
    # Minimum: 5-byte TLS record + 4-byte handshake + 2-byte version + 32-byte random + 1-byte sid_len
    if n < 44:
        return None
    if buf[0] != 0x16 or buf[1] != 0x03 or buf[5] != 0x01:
        return None

    offset = 43
    sid_len = buf[offset]
    offset += 1 + sid_len
    if offset + 2 > n:
        return None

    cipher_len = struct.unpack_from("!H", buf, offset)[0]
    offset += 2 + cipher_len
    if offset + 1 > n:
        return None

    comp_len = buf[offset]
    offset += 1 + comp_len
    if offset + 2 > n:
        return None

    ext_total_len = struct.unpack_from("!H", buf, offset)[0]
    offset += 2
    ext_end = min(n, offset + ext_total_len)

    while offset + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", buf, offset)
        offset += 4
        if offset + ext_len > ext_end:
            return None

        if ext_type == 0x0000:
            if ext_len < 5:
                return None
            list_len = struct.unpack_from("!H", buf, offset)[0]
            pos = offset + 2
            list_end = min(offset + ext_len, pos + list_len)
            while pos + 3 <= list_end:
                name_type = buf[pos]
                name_len = struct.unpack_from("!H", buf, pos + 1)[0]
                pos += 3
                if pos + name_len > list_end:
                    return None
                if name_type == 0x00:
                    hostname = bytes(buf[pos : pos + name_len]).decode(
                        "utf-8", errors="ignore"
                    ).strip().lower()
                    return hostname or None
                pos += name_len
            return None

        offset += ext_len

    return None


def extract_http_host(payload: bytes | memoryview) -> str | None:
    """Extract the Host header from an HTTP/1.x request payload, or None."""
    raw = bytes(payload)
    if not any(raw.startswith(method) for method in _HTTP_METHODS):
        return None

    header_end = raw.find(b"\r\n\r\n")
    if header_end == -1:
        header_end = raw.find(b"\n\n")
    header_block = raw[:header_end] if header_end != -1 else raw

    for line in header_block.splitlines()[1:]:
        if line[:5].lower() == b"host:":
            value = line[5:].decode("latin-1", errors="ignore").strip().lower()
            if not value:
                return None
            if value.startswith("["):
                end_bracket = value.find("]")
                return value[1:end_bracket] if end_bracket != -1 else value
            return value.split(":", 1)[0] or None

    return None


def extract_dns_query(payload: bytes | memoryview) -> str | None:
    """Extract the first queried QNAME from a DNS standard query (QR=0), or None."""
    buf = memoryview(payload)
    n = len(buf)
    if n < 12:
        return None

    _txid, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack_from(
        "!HHHHHH", buf, 0
    )
    is_response = (flags & 0x8000) != 0
    if is_response or qdcount == 0:
        return None

    offset = 12
    labels: list[str] = []
    while offset < n:
        length = buf[offset]
        offset += 1
        if length == 0:
            break
        if (length & 0xC0) != 0 or length > 63:
            return None
        if offset + length > n:
            return None
        labels.append(bytes(buf[offset : offset + length]).decode("ascii", errors="ignore"))
        offset += length
    else:
        return None

    domain = ".".join(labels).strip(".").lower()
    return domain or None


def classify_flow(
    domain: str | None,
    src_port: int,
    dst_port: int,
    protocol: int,
    tls_seen: bool = False,
    http_seen: bool = False,
) -> AppType:
    """Classify a flow using extracted domain patterns and transport heuristics."""
    if domain:
        lowered = domain.lower()
        for patterns, app_type in _DOMAIN_APP_PATTERNS:
            if any(pat in lowered for pat in patterns):
                return app_type

    if src_port == 53 or dst_port == 53:
        return AppType.DNS
    if protocol == PROTO_UDP and (src_port == 443 or dst_port == 443):
        return AppType.QUIC
    if tls_seen:
        return AppType.HTTPS if (src_port == 443 or dst_port == 443) else AppType.TLS
    if http_seen:
        return AppType.HTTP
    if protocol == PROTO_TCP and (src_port == 443 or dst_port == 443):
        return AppType.HTTPS
    if protocol == PROTO_TCP and (src_port == 80 or dst_port == 80):
        return AppType.HTTP
    return AppType.UNKNOWN
