"""Minimal reader and writer for the classic libpcap file format."""

from __future__ import annotations

import struct
from typing import BinaryIO, Iterator

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


class PcapError(ValueError):
    pass


def read_pcap(f: BinaryIO) -> Iterator[tuple[float, int, bytes]]:
    """Yield (timestamp_seconds, linktype, frame_bytes) for each record."""
    header = f.read(24)
    if len(header) < 24:
        raise PcapError("file too short for a pcap global header")
    magic = header[:4]
    if magic not in _MAGICS:
        if magic == b"\x0a\x0d\x0d\x0a":
            raise PcapError("pcapng is not supported; convert with `editcap -F pcap`")
        raise PcapError("not a pcap file (bad magic number)")
    endian, frac = _MAGICS[magic]
    _, _, _, _, _, linktype = struct.unpack(endian + "HHiIII", header[4:])
    while True:
        rec = f.read(16)
        if not rec:
            return
        if len(rec) < 16:
            raise PcapError("truncated record header")
        sec, sub, incl, _orig = struct.unpack(endian + "IIII", rec)
        data = f.read(incl)
        if len(data) < incl:
            raise PcapError("truncated packet data")
        yield sec + sub * frac, linktype, data


def write_pcap(f: BinaryIO, frames, linktype: int = LINKTYPE_ETHERNET) -> None:
    """Write (timestamp, frame_bytes) pairs as a microsecond pcap file."""
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
    for ts, data in frames:
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        f.write(data)
