"""Generate a synthetic capture with normal traffic, a port scan, a host sweep
and a SYN flood, for trying out flowscope without real network data.

    python examples/make_demo_pcap.py demo.pcap
"""

import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flowscope.packets import ACK, FIN, PSH, RST, SYN, build_frame  # noqa: E402
from flowscope.pcap import write_pcap  # noqa: E402


def tcp_session(t, c, s, sport, dport, nbytes=800):
    f = []
    f.append((t, build_frame(c, s, "TCP", sport, dport, SYN)))
    f.append((t + 0.01, build_frame(s, c, "TCP", dport, sport, SYN | ACK)))
    f.append((t + 0.02, build_frame(c, s, "TCP", sport, dport, ACK)))
    f.append((t + 0.03, build_frame(c, s, "TCP", sport, dport, PSH | ACK, b"x" * 120)))
    f.append((t + 0.05, build_frame(s, c, "TCP", dport, sport, PSH | ACK, b"y" * nbytes)))
    f.append((t + 0.06, build_frame(c, s, "TCP", sport, dport, FIN | ACK)))
    f.append((t + 0.07, build_frame(s, c, "TCP", dport, sport, FIN | ACK)))
    return f


def main(out):
    rng = random.Random(42)
    t0 = 1_700_000_000.0
    frames = []
    clients = [f"10.0.0.{i}" for i in range(10, 30)]
    for i in range(150):  # ordinary web and DNS traffic
        c = rng.choice(clients)
        t = t0 + rng.uniform(0, 120)
        frames += tcp_session(t, c, "10.0.1.80", rng.randint(40000, 60000), 443, rng.randint(300, 5000))
        frames.append((t + 0.001, build_frame(c, "10.0.1.53", "UDP", rng.randint(40000, 60000), 53, payload=b"q" * 30)))
    for port in range(1, 200):  # vertical scan from an outside host
        t = t0 + 30 + port * 0.05
        frames.append((t, build_frame("203.0.113.7", "10.0.1.80", "TCP", 55555, port, SYN)))
        if port not in (22, 80, 443):
            frames.append((t + 0.001, build_frame("10.0.1.80", "203.0.113.7", "TCP", port, 55555, RST | ACK)))
    for h in range(1, 60):  # horizontal sweep for SSH
        frames.append((t0 + 70 + h * 0.1, build_frame("198.51.100.9", f"10.0.2.{h}", "TCP", 40001, 22, SYN)))
    for k in range(400):  # SYN flood from spoofed sources
        src = f"192.0.2.{rng.randint(1, 254)}"
        frames.append((t0 + 90 + k * 0.01, build_frame(src, "10.0.1.80", "TCP", rng.randint(1024, 65535), 443, SYN)))
    frames.sort(key=lambda x: x[0])
    with open(out, "wb") as f:
        write_pcap(f, frames)
    print(f"wrote {len(frames)} packets to {out}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "demo.pcap")
