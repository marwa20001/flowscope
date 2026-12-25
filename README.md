# FlowScope: Network Packet Analyser

[![tests](https://github.com/marwa20001/flowscope/actions/workflows/tests.yml/badge.svg)](https://github.com/marwa20001/flowscope/actions/workflows/tests.yml)

A packet-capture analyser written in **pure Python** (standard library only). It reads `.pcap` files, decodes Ethernet, 802.1Q VLAN, IPv4, TCP, UDP and ICMP headers byte by byte, groups packets into bidirectional flows, and flags three classic attack patterns: **port scans, host sweeps and SYN floods**.

It shows what tools like Wireshark, Zeek and NetFlow collectors do underneath, without hiding the protocol details behind a library.

## Features

* **pcap reader and writer**: little- and big-endian files, microsecond and nanosecond timestamps, Ethernet and raw-IP link types, clear errors for truncated files and pcapng.
* **Header decoding** with `struct`: IHL-aware IPv4 parsing, fragment handling, TCP flags, VLAN tags, ICMP type and code.
* **Flow table**: 5-tuple keys matched in both directions, idle timeout, per-direction packet and byte counts, and a TCP state label:
  `SF` (opened and closed), `EST` (opened), `S0` (SYN with no reply), `REJ` (refused with RST).
* **Detectors** using sliding time windows:

  | Detector | Rule (defaults) |
  |---|---|
  | Port scan | one source reaches ≥ 20 distinct ports on one host within 60 s |
  | Host sweep | one source reaches the same port on ≥ 20 hosts within 60 s |
  | SYN flood | ≥ 100 half-open (`S0`) connections to one service within 10 s |

* **CLI** with `summary`, `flows` (CSV export) and `detect` (exit code 1 when alerts fire, so it can run in scripts).

## Quick start

```bash
pip install -e .             # installs the `flowscope` command; no dependencies
python examples/make_demo_pcap.py demo.pcap
flowscope summary demo.pcap
flowscope detect demo.pcap
flowscope flows demo.pcap --csv flows.csv
```

It works the same on real captures, for example from `tcpdump -i eth0 -w capture.pcap` (convert pcapng with `editcap -F pcap in.pcapng out.pcap`).

## Demo output

`examples/make_demo_pcap.py` writes a **synthetic** two-minute capture: 150 HTTPS sessions and 150 DNS queries from 20 clients, plus a vertical scan of ports 1 to 199, an SSH sweep across 59 hosts, and a 400-packet SYN flood from spoofed addresses.

```
$ flowscope summary demo.pcap
packets: 2055  flows: 957  duration: 118.6s  bytes: 498902
protocols: {'TCP': 1905, 'UDP': 150}
flow states: {'SF': 149, '-': 150, 'REJ': 197, 'S0': 461}
top talkers (bytes sent):
  10.0.1.80        421882
  203.0.113.7      7960
  ...

$ flowscope detect demo.pcap
[PORT_SCAN] 203.0.113.7 -> 10.0.1.80: 199 ports in 60s, 199 unanswered or refused
[HOST_SWEEP] 198.51.100.9 -> *:22/TCP: 59 hosts probed on port 22
[SYN_FLOOD] 199 sources -> 10.0.1.80:443: 400 half-open connections in 10s
3 alert(s)
```

All three injected attacks are found and the normal traffic raises no alert. Because the attacks were generated to be obvious, this demonstrates that the logic works; it is not a measure of detection accuracy on real traffic.

## Tests

```bash
pip install pytest && pytest -q    # 10 tests
```

Tests build frames from scratch (with valid IPv4 checksums), write them to in-memory pcap files and check decoding, flow states, timeouts, each detector, the absence of false alerts on normal sessions, and the CLI.

## Layout

```
flowscope/pcap.py     pcap file format
flowscope/packets.py  header decoding, frame builder, IPv4 checksum
flowscope/flows.py    flow table and TCP state labels
flowscope/detect.py   sliding-window detectors
flowscope/cli.py      command-line interface
```

## Limitations and next steps

* IPv6, pcapng and TCP stream reassembly are not implemented.
* Thresholds are fixed rules. Slow scans spread over hours and distributed scans from many sources will not trigger them.
* The flow CSV can feed a machine-learning detector such as my `network-intrusion-detection` project.

## License

MIT
