import struct
from pathlib import Path

import pytest

from dpi_engine.models import RawPacket
from dpi_engine.pcap import PcapGlobalHeader, PcapReader, PcapWriter


@pytest.mark.parametrize(
    ("endian", "magic", "expected_ns"),
    [
        ("<", 0xA1B2C3D4, False),
        (">", 0xA1B2C3D4, False),
        ("<", 0xA1B23C4D, True),
        (">", 0xA1B23C4D, True),
    ],
)
def test_pcap_round_trip_endianness_and_precision(
    tmp_path: Path, endian: str, magic: int, expected_ns: bool
):
    src_path = tmp_path / f"in_{endian == '>'}_{magic:x}.pcap"
    dst_path = tmp_path / f"out_{endian == '>'}_{magic:x}.pcap"

    ghdr = struct.pack(f"{endian}IHHIIII", magic, 2, 4, 0, 0, 65535, 1)
    payload_1 = bytes(range(24))
    payload_2 = b"\xde\xad\xbe\xef" * 10
    rec_1 = struct.pack(f"{endian}IIII", 1700000000, 12345, len(payload_1), len(payload_1)) + payload_1
    rec_2 = struct.pack(f"{endian}IIII", 1700000001, 67890, len(payload_2), len(payload_2) + 4) + payload_2
    src_path.write_bytes(ghdr + rec_1 + rec_2)

    with PcapReader(src_path) as reader:
        assert reader.header.endian == endian
        assert reader.header.is_nanosecond is expected_ns
        assert reader.header.network == 1
        pkts = list(reader)
        with PcapWriter(dst_path, reader.header) as writer:
            for pkt in pkts:
                writer.write(pkt)

    assert len(pkts) == 2
    assert pkts[0].data == payload_1
    assert pkts[1].orig_len == len(payload_2) + 4
    assert dst_path.read_bytes() == src_path.read_bytes()


def test_pcap_empty_capture_and_default_writer(tmp_path: Path):
    out_path = tmp_path / "default.pcap"
    pkt = RawPacket(ts_sec=100, ts_usec=200, orig_len=14, data=b"\x01" * 14)

    with PcapWriter(out_path) as writer:
        writer.write(pkt)

    with PcapReader(out_path) as reader:
        assert reader.header.endian == "<"
        assert reader.header.magic_number == 0xA1B2C3D4
        pkts = list(reader)

    assert len(pkts) == 1
    assert pkts[0] == pkt

    empty_path = tmp_path / "empty.pcap"
    empty_path.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    with PcapReader(empty_path) as reader:
        assert list(reader) == []


def test_pcap_rejects_invalid_magic_linktype_and_truncation(tmp_path: Path):
    bad_magic = tmp_path / "bad_magic.pcap"
    bad_magic.write_bytes(b"NOTAPCAP" + b"\x00" * 16)
    with pytest.raises(ValueError, match="magic"):
        with PcapReader(bad_magic):
            pass

    short_ghdr = tmp_path / "short_ghdr.pcap"
    short_ghdr.write_bytes(b"\xd4\xc3\xb2\xa1\x02\x00")
    with pytest.raises(ValueError, match="global header"):
        with PcapReader(short_ghdr):
            pass

    bad_link = tmp_path / "bad_link.pcap"
    bad_link.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    with pytest.raises(ValueError, match="link"):
        with PcapReader(bad_link):
            pass

    trunc_phdr = tmp_path / "trunc_phdr.pcap"
    ghdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    trunc_phdr.write_bytes(ghdr + b"\x01\x02\x03")
    with pytest.raises(ValueError, match="packet header"):
        with PcapReader(trunc_phdr) as r:
            list(r)

    trunc_payload = tmp_path / "trunc_payload.pcap"
    phdr = struct.pack("<IIII", 1, 2, 50, 50)
    trunc_payload.write_bytes(ghdr + phdr + b"\x00" * 10)
    with pytest.raises(ValueError, match="packet data"):
        with PcapReader(trunc_payload) as r:
            list(r)
