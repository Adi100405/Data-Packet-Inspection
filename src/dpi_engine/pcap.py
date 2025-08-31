"""Endianness-aware PCAP reader and writer using Python stdlib struct."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import BinaryIO, Iterator

from dpi_engine.models import RawPacket

PCAP_GLOBAL_HEADER_SIZE = 24
PCAP_PACKET_HEADER_SIZE = 16
LINKTYPE_ETHERNET = 1

_MAGIC_MAP: dict[bytes, tuple[str, bool]] = {
    b"\xd4\xc3\xb2\xa1": ("<", False),  # Little-endian microsecond (0xA1B2C3D4)
    b"\xa1\xb2\xc3\xd4": (">", False),  # Big-endian microsecond (0xA1B2C3D4)
    b"\x4d\x3c\xb2\xa1": ("<", True),   # Little-endian nanosecond (0xA1B23C4D)
    b"\xa1\xb2\x3c\x4d": (">", True),   # Big-endian nanosecond (0xA1B23C4D)
}


class PcapFormatError(ValueError):
    """Raised when a capture is truncated or uses an unsupported PCAP format."""

    def __init__(self, path: Path, detail: str) -> None:
        super().__init__(f"Invalid PCAP file {path}: {detail}")
        self.path = path
        self.detail = detail


class PcapStateError(RuntimeError):
    """Raised when a reader or writer is used outside its open lifecycle."""


@dataclass(frozen=True, slots=True)
class PcapGlobalHeader:
    """24-byte PCAP global file header."""

    magic_number: int = 0xA1B2C3D4
    version_major: int = 2
    version_minor: int = 4
    thiszone: int = 0
    sigfigs: int = 0
    snaplen: int = 65535
    network: int = LINKTYPE_ETHERNET
    endian: str = "<"
    is_nanosecond: bool = False

    def pack(self) -> bytes:
        """Serialize the 24-byte global header using its configured byte order."""
        return struct.pack(
            f"{self.endian}IHHIIII",
            self.magic_number,
            self.version_major,
            self.version_minor,
            self.thiszone & 0xFFFFFFFF,
            self.sigfigs,
            self.snaplen,
            self.network,
        )


class PcapReader:
    """Streaming reader for standard libpcap (.pcap) captures."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._fp: BinaryIO | None = None
        self._header: PcapGlobalHeader | None = None
        self._pkt_struct: struct.Struct | None = None

    @property
    def header(self) -> PcapGlobalHeader:
        """Return the parsed PCAP global header (requires opened reader)."""
        if self._header is None:
            raise PcapStateError("PcapReader is not open")
        return self._header

    def open(self) -> "PcapReader":
        """Open the PCAP file and validate its 24-byte global header."""
        if self._fp is not None:
            return self
        fp = self.path.open("rb")
        opened = False
        try:
            raw_header = fp.read(PCAP_GLOBAL_HEADER_SIZE)
            if len(raw_header) < PCAP_GLOBAL_HEADER_SIZE:
                raise PcapFormatError(
                    self.path,
                    "truncated global header "
                    f"(expected {PCAP_GLOBAL_HEADER_SIZE} bytes, got {len(raw_header)})",
                )
            magic_bytes = raw_header[:4]
            magic_info = _MAGIC_MAP.get(magic_bytes)
            if magic_info is None:
                raise PcapFormatError(
                    self.path,
                    f"unsupported magic number 0x{magic_bytes.hex()}",
                )
            endian, is_ns = magic_info
            magic, ver_maj, ver_min, thiszone, sigfigs, snaplen, network = struct.unpack(
                f"{endian}IHHiIII", raw_header
            )
            if network != LINKTYPE_ETHERNET:
                raise PcapFormatError(
                    self.path,
                    f"unsupported link type {network}; only Ethernet "
                    f"({LINKTYPE_ETHERNET}) is supported",
                )
            self._header = PcapGlobalHeader(
                magic_number=magic,
                version_major=ver_maj,
                version_minor=ver_min,
                thiszone=thiszone,
                sigfigs=sigfigs,
                snaplen=snaplen,
                network=network,
                endian=endian,
                is_nanosecond=is_ns,
            )
            self._pkt_struct = struct.Struct(f"{endian}IIII")
            self._fp = fp
            opened = True
            return self
        finally:
            if not opened:
                fp.close()

    def close(self) -> None:
        """Close the underlying file stream."""
        if self._fp is not None:
            self._fp.close()
            self._fp = None

    def __enter__(self) -> "PcapReader":
        return self.open()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def __iter__(self) -> Iterator[RawPacket]:
        if self._fp is None or self._pkt_struct is None:
            raise PcapStateError("PcapReader must be opened before iteration")
        fp = self._fp
        pkt_struct = self._pkt_struct
        while True:
            raw_pkt_hdr = fp.read(PCAP_PACKET_HEADER_SIZE)
            if not raw_pkt_hdr:
                break
            if len(raw_pkt_hdr) < PCAP_PACKET_HEADER_SIZE:
                raise PcapFormatError(
                    self.path,
                    "truncated packet header "
                    f"(expected {PCAP_PACKET_HEADER_SIZE} bytes, got {len(raw_pkt_hdr)})",
                )
            ts_sec, ts_usec, incl_len, orig_len = pkt_struct.unpack(raw_pkt_hdr)
            data = fp.read(incl_len)
            if len(data) < incl_len:
                raise PcapFormatError(
                    self.path,
                    f"truncated packet data (expected {incl_len} bytes, got {len(data)})",
                )
            yield RawPacket(ts_sec=ts_sec, ts_usec=ts_usec, orig_len=orig_len, data=data)


class PcapWriter:
    """Streaming writer for standard libpcap (.pcap) captures."""

    def __init__(self, path: str | Path, header: PcapGlobalHeader | None = None) -> None:
        self.path = Path(path)
        self.header = header if header is not None else PcapGlobalHeader()
        self._fp: BinaryIO | None = None
        self._pkt_struct = struct.Struct(f"{self.header.endian}IIII")

    def open(self) -> "PcapWriter":
        """Create/open the output PCAP file and write the global header."""
        if self._fp is not None:
            return self
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fp = self.path.open("wb")
        opened = False
        try:
            fp.write(self.header.pack())
            self._fp = fp
            opened = True
            return self
        finally:
            if not opened:
                fp.close()

    def write(self, packet: RawPacket) -> None:
        """Write a single RawPacket record to the output PCAP file."""
        if self._fp is None:
            raise PcapStateError("PcapWriter is not open")
        self._fp.write(
            self._pkt_struct.pack(
                packet.ts_sec,
                packet.ts_usec,
                len(packet.data),
                packet.orig_len,
            )
        )
        self._fp.write(packet.data)

    def close(self) -> None:
        """Flush and close the underlying file stream."""
        if self._fp is not None:
            self._fp.close()
            self._fp = None

    def __enter__(self) -> "PcapWriter":
        return self.open()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()
