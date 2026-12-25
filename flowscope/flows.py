"""Bidirectional flow aggregation with idle timeout."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable

from .packets import ACK, FIN, RST, SYN, Packet


@dataclass
class Flow:
    src: str
    sport: int
    dst: str
    dport: int
    proto: str
    start: float
    end: float
    packets_fwd: int = 0
    packets_bwd: int = 0
    bytes_fwd: int = 0
    bytes_bwd: int = 0
    flags_seen: set = field(default_factory=set)
    syn: int = 0
    synack: int = 0
    rst: int = 0
    fin: int = 0

    @property
    def duration(self) -> float:
        return self.end - self.start

    @property
    def packets(self) -> int:
        return self.packets_fwd + self.packets_bwd

    @property
    def bytes(self) -> int:
        return self.bytes_fwd + self.bytes_bwd

    @property
    def state(self) -> str:
        """Rough TCP state: how far the connection got."""
        if self.proto != "TCP":
            return "-"
        if self.syn and not self.synack:
            return "REJ" if self.rst else "S0"  # no reply / refused
        if self.synack and self.fin:
            return "SF"  # established and closed normally
        if self.synack:
            return "EST"
        return "OTH"

    def as_row(self) -> dict:
        return {
            "src": self.src, "sport": self.sport, "dst": self.dst, "dport": self.dport,
            "proto": self.proto, "start": round(self.start, 6), "duration": round(self.duration, 6),
            "packets_fwd": self.packets_fwd, "packets_bwd": self.packets_bwd,
            "bytes_fwd": self.bytes_fwd, "bytes_bwd": self.bytes_bwd, "state": self.state,
        }


def build_flows(packets: Iterable[Packet], idle_timeout: float = 60.0) -> list[Flow]:
    """Group packets into flows keyed by the 5-tuple, in either direction.

    The first packet seen defines the forward direction. A flow ends when no
    packet has been seen for ``idle_timeout`` seconds; a later packet with the
    same key starts a new flow.
    """
    active: dict[tuple, Flow] = {}
    done: list[Flow] = []
    for p in packets:
        fwd_key = (p.src, p.sport, p.dst, p.dport, p.proto)
        bwd_key = (p.dst, p.dport, p.src, p.sport, p.proto)
        key = fwd_key if fwd_key in active else bwd_key if bwd_key in active else None
        if key is not None and p.ts - active[key].end > idle_timeout:
            done.append(active.pop(key))
            key = None
        if key is None:
            key = fwd_key
            active[key] = Flow(p.src, p.sport, p.dst, p.dport, p.proto, p.ts, p.ts)
        f = active[key]
        forward = key == fwd_key
        f.end = max(f.end, p.ts)
        if forward:
            f.packets_fwd += 1
            f.bytes_fwd += p.length
        else:
            f.packets_bwd += 1
            f.bytes_bwd += p.length
        if p.proto == "TCP":
            if p.flags & SYN and not p.flags & ACK:
                f.syn += 1
            if p.flags & SYN and p.flags & ACK:
                f.synack += 1
            if p.flags & RST:
                f.rst += 1
            if p.flags & FIN:
                f.fin += 1
            f.flags_seen.add(p.flag_str)
    done.extend(active.values())
    return sorted(done, key=lambda f: f.start)
