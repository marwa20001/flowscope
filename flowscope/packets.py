"""Decode Ethernet, 802.1Q, IPv4, TCP, UDP and ICMP headers."""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

from .pcap import LINKTYPE_ETHERNET, LINKTYPE_RAW

ETH_IPV4 = 0x0800
ETH_VLAN = 0x8100
PROTO = {1: "ICMP", 6: "TCP", 17: "UDP"}

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
FLAG_NAMES = [(FIN, "F"), (SYN, "S"), (RST, "R"), (PSH, "P"), (ACK, "A"), (URG, "U")]


@dataclass(frozen=True)
class Packet:
    ts: float
    src: str
    dst: str
    proto: str
    length: int
    sport: int = 0
    dport: int = 0
    flags: int = 0
    vlan: int | None = None

    @property
    def flag_str(self) -> str:
        return "".join(n for bit, n in FLAG_NAMES if self.flags & bit)


def decode(ts: float, linktype: int, frame: bytes) -> Packet | None:
    """Return a Packet for IPv4 frames, or None for anything else."""
    vlan = None
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        if ethertype == ETH_VLAN:
            if len(frame) < 18:
                return None
            vlan = struct.unpack("!H", frame[14:16])[0] & 0x0FFF
            ethertype = struct.unpack("!H", frame[16:18])[0]
            offset = 18
        if ethertype != ETH_IPV4:
            return None
        ip = frame[offset:]
    elif linktype == LINKTYPE_RAW:
        ip = frame
    else:
        return None
    return _decode_ipv4(ts, ip, vlan)


def _decode_ipv4(ts: float, ip: bytes, vlan) -> Packet | None:
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ihl < 20 or len(ip) < ihl:
        return None
    total_len, frag = struct.unpack("!H2xH", ip[2:8])
    proto_num = ip[9]
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    proto = PROTO.get(proto_num, str(proto_num))
    l4 = ip[ihl:]
    sport = dport = flags = 0
    first_fragment = (frag & 0x1FFF) == 0
    if first_fragment and proto == "TCP" and len(l4) >= 14:
        sport, dport = struct.unpack("!HH", l4[:4])
        flags = l4[13]
    elif first_fragment and proto == "UDP" and len(l4) >= 4:
        sport, dport = struct.unpack("!HH", l4[:4])
    elif proto == "ICMP" and len(l4) >= 2:
        sport, dport = l4[0], l4[1]  # ICMP type and code
    return Packet(ts, src, dst, proto, total_len, sport, dport, flags, vlan)


# ---- builders used by tests and the demo generator ---------------------------

def build_frame(src, dst, proto="TCP", sport=0, dport=0, flags=0, payload=b"", vlan=None) -> bytes:
    """Build an Ethernet/IPv4 frame with a valid IPv4 header checksum."""
    if proto == "TCP":
        l4 = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 65535, 0, 0) + payload
        pnum = 6
    elif proto == "UDP":
        l4 = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
        pnum = 17
    elif proto == "ICMP":
        l4 = struct.pack("!BBHHH", sport, dport, 0, 0, 0) + payload
        pnum = 1
    else:
        raise ValueError(proto)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(l4), 0, 0, 64, pnum, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", ipv4_checksum(hdr)) + hdr[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01"
    if vlan is not None:
        eth += struct.pack("!HH", ETH_VLAN, vlan)
    eth += struct.pack("!H", ETH_IPV4)
    return eth + hdr + l4


def ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    s = sum(struct.unpack(f"!{len(header) // 2}H", header))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF
