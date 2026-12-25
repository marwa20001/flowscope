"""Command-line interface.

    flowscope summary capture.pcap
    flowscope flows capture.pcap --csv flows.csv
    flowscope detect capture.pcap
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter

from . import __version__
from .detect import run_all, top_talkers
from .flows import build_flows
from .packets import decode
from .pcap import PcapError, read_pcap


def load_packets(path):
    with open(path, "rb") as f:
        pkts = [p for p in (decode(*rec) for rec in read_pcap(f)) if p is not None]
    return pkts


def cmd_summary(args):
    pkts = load_packets(args.pcap)
    if not pkts:
        print("no IPv4 packets found")
        return
    flows = build_flows(pkts, args.timeout)
    span = pkts[-1].ts - pkts[0].ts
    print(f"packets: {len(pkts)}  flows: {len(flows)}  duration: {span:.1f}s  bytes: {sum(p.length for p in pkts)}")
    print("protocols:", dict(Counter(p.proto for p in pkts)))
    print("flow states:", dict(Counter(f.state for f in flows)))
    print("top talkers (bytes sent):")
    for host, b in top_talkers(flows):
        print(f"  {host:<16} {b}")


def cmd_flows(args):
    flows = build_flows(load_packets(args.pcap), args.timeout)
    rows = [f.as_row() for f in flows]
    out = open(args.csv, "w", newline="") if args.csv else sys.stdout
    if rows:
        w = csv.DictWriter(out, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    if args.csv:
        out.close()
        print(f"wrote {len(rows)} flows to {args.csv}")


def cmd_detect(args):
    alerts = run_all(build_flows(load_packets(args.pcap), args.timeout))
    for a in alerts:
        print(a)
    print(f"{len(alerts)} alert(s)")
    return 1 if alerts else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="flowscope")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in [("summary", cmd_summary), ("flows", cmd_flows), ("detect", cmd_detect)]:
        p = sub.add_parser(name)
        p.add_argument("pcap")
        p.add_argument("--timeout", type=float, default=60.0, help="flow idle timeout in seconds")
        if name == "flows":
            p.add_argument("--csv")
        p.set_defaults(fn=fn)
    args = ap.parse_args(argv)
    try:
        return args.fn(args) or 0
    except (PcapError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
