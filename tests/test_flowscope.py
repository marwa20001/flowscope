import io
import struct

import pytest

from flowscope.cli import main
from flowscope.detect import host_sweeps, port_scans, run_all, syn_floods
from flowscope.flows import build_flows
from flowscope.packets import ACK, FIN, RST, SYN, build_frame, decode, ipv4_checksum
from flowscope.pcap import LINKTYPE_ETHERNET, PcapError, read_pcap, write_pcap


def roundtrip(frames):
    buf = io.BytesIO()
    write_pcap(buf, frames)
    buf.seek(0)
    return [decode(*r) for r in read_pcap(buf)]


def test_pcap_roundtrip_and_decode():
    pkts = roundtrip([(1.5, build_frame("10.0.0.1", "10.0.0.2", "TCP", 1234, 80, SYN))])
    p = pkts[0]
    assert (p.src, p.dst, p.proto, p.sport, p.dport) == ("10.0.0.1", "10.0.0.2", "TCP", 1234, 80)
    assert p.flag_str == "S" and p.ts == pytest.approx(1.5)


def test_vlan_udp_icmp():
    pkts = roundtrip([
        (0, build_frame("1.1.1.1", "2.2.2.2", "UDP", 5000, 53, payload=b"abc", vlan=42)),
        (1, build_frame("1.1.1.1", "2.2.2.2", "ICMP", 8, 0)),
    ])
    assert pkts[0].vlan == 42 and pkts[0].proto == "UDP" and pkts[0].dport == 53
    assert pkts[1].proto == "ICMP" and pkts[1].sport == 8


def test_big_endian_and_bad_magic():
    frame = build_frame("10.0.0.1", "10.0.0.2", "UDP", 1, 2)
    data = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, LINKTYPE_ETHERNET)
    data += struct.pack(">IIII", 10, 0, len(frame), len(frame)) + frame
    recs = list(read_pcap(io.BytesIO(data)))
    assert recs[0][0] == 10 and decode(*recs[0]).dport == 2
    with pytest.raises(PcapError):
        list(read_pcap(io.BytesIO(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)))
    with pytest.raises(PcapError):
        list(read_pcap(io.BytesIO(data[:-3])))


def test_ipv4_checksum_valid():
    frame = build_frame("192.168.1.1", "8.8.8.8", "TCP", 1, 2, SYN)
    assert ipv4_checksum(frame[14:34]) == 0  # checksum over a valid header is zero


def test_non_ip_frame_ignored():
    arp = b"\xff" * 12 + b"\x08\x06" + b"\x00" * 28
    assert decode(0, LINKTYPE_ETHERNET, arp) is None


def session(t, c, s, sport, dport):
    return [
        (t, build_frame(c, s, "TCP", sport, dport, SYN)),
        (t + 0.1, build_frame(s, c, "TCP", dport, sport, SYN | ACK)),
        (t + 0.2, build_frame(c, s, "TCP", sport, dport, ACK, b"hi")),
        (t + 0.3, build_frame(c, s, "TCP", sport, dport, FIN | ACK)),
    ]


def test_flow_aggregation_bidirectional_and_states():
    pkts = roundtrip(session(0, "10.0.0.1", "10.0.0.2", 4000, 80)
                     + [(1, build_frame("10.0.0.1", "10.0.0.3", "TCP", 4001, 22, SYN)),
                        (1.1, build_frame("10.0.0.3", "10.0.0.1", "TCP", 22, 4001, RST | ACK))])
    flows = build_flows(pkts)
    assert len(flows) == 2
    web, ssh = flows
    assert web.packets_fwd == 3 and web.packets_bwd == 1 and web.state == "SF"
    assert ssh.state == "REJ"


def test_idle_timeout_splits_flows():
    frames = [(0, build_frame("1.1.1.1", "2.2.2.2", "UDP", 1, 2)),
              (100, build_frame("1.1.1.1", "2.2.2.2", "UDP", 1, 2))]
    assert len(build_flows(roundtrip(frames), idle_timeout=60)) == 2
    assert len(build_flows(roundtrip(frames), idle_timeout=200)) == 1


def test_detectors():
    frames = [(p * 0.1, build_frame("6.6.6.6", "10.0.0.5", "TCP", 999, p, SYN)) for p in range(1, 40)]
    frames += [(10 + h * 0.1, build_frame("7.7.7.7", f"10.1.0.{h}", "TCP", 5, 22, SYN)) for h in range(1, 30)]
    frames += [(20 + k * 0.01, build_frame(f"9.9.{k // 250}.{k % 250}", "10.0.0.9", "TCP", 1000 + k, 443, SYN))
               for k in range(150)]
    frames += session(30, "10.0.0.1", "10.0.0.2", 4000, 80)
    flows = build_flows(roundtrip(frames))
    assert [a.source for a in port_scans(flows)] == ["6.6.6.6"]
    assert [a.source for a in host_sweeps(flows)] == ["7.7.7.7"]
    floods = syn_floods(flows)
    assert len(floods) == 1 and floods[0].target == "10.0.0.9:443"
    assert {a.kind for a in run_all(flows)} == {"PORT_SCAN", "HOST_SWEEP", "SYN_FLOOD"}


def test_normal_traffic_raises_no_alerts():
    frames = []
    for i in range(50):
        frames += session(i, f"10.0.0.{i % 10 + 1}", "10.0.0.200", 40000 + i, 443)
    assert run_all(build_flows(roundtrip(frames))) == []


def test_cli(tmp_path, capsys):
    p = tmp_path / "t.pcap"
    with open(p, "wb") as f:
        write_pcap(f, session(0, "10.0.0.1", "10.0.0.2", 4000, 80))
    assert main(["summary", str(p)]) == 0
    assert "flows: 1" in capsys.readouterr().out
    assert main(["detect", str(p)]) == 0
    out = tmp_path / "f.csv"
    main(["flows", str(p), "--csv", str(out)])
    assert out.read_text().splitlines()[0].startswith("src,sport,dst")
    assert main(["summary", str(tmp_path / "missing.pcap")]) == 2
