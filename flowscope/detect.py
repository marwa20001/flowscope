"""Rule-based detectors for common reconnaissance and flooding patterns."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

from .flows import Flow


@dataclass
class Alert:
    kind: str
    source: str
    target: str
    count: int
    start: float
    detail: str

    def __str__(self) -> str:
        return f"[{self.kind}] {self.source} -> {self.target}: {self.detail}"


def _windows(items, window):
    """Yield groups of items (sorted by .start) that fall within ``window`` seconds."""
    items = sorted(items, key=lambda f: f.start)
    lo = 0
    for hi in range(len(items)):
        while items[hi].start - items[lo].start > window:
            lo += 1
        yield items[lo : hi + 1]


def port_scans(flows: list[Flow], min_ports: int = 20, window: float = 60.0) -> list[Alert]:
    """One source touching many distinct ports on one host, mostly unanswered."""
    by_pair = defaultdict(list)
    for f in flows:
        if f.proto in ("TCP", "UDP"):
            by_pair[(f.src, f.dst)].append(f)
    alerts = []
    for (src, dst), fl in by_pair.items():
        w = max(_windows(fl, window), key=lambda g: len({f.dport for f in g}))
        n_ports = len({f.dport for f in w})
        if n_ports >= min_ports:
            failed = sum(f.state in ("S0", "REJ") for f in w)
            alerts.append(Alert("PORT_SCAN", src, dst, n_ports, w[0].start,
                                f"{n_ports} ports in {window:.0f}s, {failed} unanswered or refused"))
    return alerts


def host_sweeps(flows: list[Flow], min_hosts: int = 20, window: float = 60.0) -> list[Alert]:
    """One source probing the same port across many hosts."""
    by_key = defaultdict(list)
    for f in flows:
        by_key[(f.src, f.proto, f.dport)].append(f)
    alerts = []
    for (src, proto, port), fl in by_key.items():
        w = max(_windows(fl, window), key=lambda g: len({f.dst for f in g}))
        n_hosts = len({f.dst for f in w})
        if n_hosts >= min_hosts:
            alerts.append(Alert("HOST_SWEEP", src, f"*:{port}/{proto}", n_hosts, w[0].start,
                                f"{n_hosts} hosts probed on port {port}"))
    return alerts


def syn_floods(flows: list[Flow], min_half_open: int = 100, window: float = 10.0) -> list[Alert]:
    """Many half-open TCP connections to one service in a short window."""
    by_target = defaultdict(list)
    for f in flows:
        if f.proto == "TCP" and f.state == "S0":
            by_target[(f.dst, f.dport)].append(f)
    alerts = []
    for (dst, port), fl in by_target.items():
        w = max(_windows(fl, window), key=len)
        if len(w) >= min_half_open:
            sources = Counter(f.src for f in w)
            alerts.append(Alert("SYN_FLOOD", f"{len(sources)} sources", f"{dst}:{port}", len(w), w[0].start,
                                f"{len(w)} half-open connections in {window:.0f}s"))
    return alerts


def top_talkers(flows: list[Flow], n: int = 5) -> list[tuple[str, int]]:
    c = Counter()
    for f in flows:
        c[f.src] += f.bytes_fwd
        c[f.dst] += f.bytes_bwd
    return c.most_common(n)


def run_all(flows: list[Flow]) -> list[Alert]:
    return sorted(port_scans(flows) + host_sweeps(flows) + syn_floods(flows), key=lambda a: a.start)
