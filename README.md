# DDoS Mitigation Tool

A defensive network security tool that learns normal traffic, detects DDoS-style
flooding attacks (SYN, UDP, ICMP, HTTP/TCP) and responds automatically with
graduated rate limiting and iptables blocking. Built with Python and Scapy, with
a live Streamlit dashboard.

> **For lab and educational use only.** Run attack tests only between machines
> you own, on an isolated network. The tool changes firewall rules when
> DRY_RUN is False.

## Features

- Packet capture in 10-second windows (Scapy) with per-window statistics
- Baseline built from normal traffic: max(mean + 3 sigma, P95, floor)
- Severity levels: NORMAL / WARNING / CRITICAL (ratio to threshold)
- Attack classification: SYN, UDP, ICMP and HTTP/TCP floods
- Offender detection by source IP share
- Graduated response: rate limit (WARNING), block for 120 s (CRITICAL)
- Whitelist and automatic block expiry, dry-run mode by default
- CSV alerts and mitigation log
- Streamlit dashboard with charts, alerts and active mitigations

## Architecture

```
Traffic -> monitor.py -> detection.py -> mitigation.py -> alerts.py -> dashboard.py
```

All stages run in one process (`engine.py`); the dashboard reads the CSV files.

## Lab setup used for testing

| VM | Role | IP |
|---|---|---|
| Kali Linux | Defender and web server (runs the tool, Apache) | 192.168.10.3 |
| Windows 11 | Legitimate client (whitelisted) | 192.168.10.4 |
| Kali Linux clone | Attacker (hping3, ab) | 192.168.10.5 |

VirtualBox Host-only network 192.168.10.0/24. Edit `INTERFACE` in `monitor.py`
and `WHITELIST` in `mitigation.py` to match your network.

## Installation

```bash
git clone https://github.com/nagendramalleddi-bit/ddos-mitigation-tool.git
cd ddos-mitigation-tool
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
sudo apt install apache2 hping3 apache2-utils iptables
```

## Usage

1. Collect a baseline while normal traffic runs (15-20 minutes or more):
   ```bash
   sudo "$(which python)" monitor.py baseline     # stop with Ctrl+C
   python baseline.py
   ```
2. Start the engine (dry-run by default):
   ```bash
   sudo "$(which python)" engine.py
   ```
3. Start the dashboard in another terminal:
   ```bash
   streamlit run dashboard.py
   ```
4. Test from the attacker VM:
   ```bash
   sudo hping3 -S -p 80 -i u2000 -c 5000 <victim-ip>       # SYN flood
   sudo hping3 --udp -p 53 -i u2000 -c 5000 <victim-ip>    # UDP flood
   sudo hping3 --icmp -i u2000 -c 5000 <victim-ip>         # ICMP flood
   ab -n 5000 -c 50 http://<victim-ip>/                     # HTTP flood
   ```
5. To enforce for real, set `DRY_RUN = False` in `mitigation.py` and restart.
   Stop the engine with Ctrl+C so the firewall chain is removed
   (`sudo iptables -L -n | grep DDOS` should print nothing).

## Results

| Test | Detected as | Status | Action |
|---|---|---|---|
| Normal traffic | none | NORMAL | none |
| SYN flood | SYN flood | CRITICAL | block 120 s |
| UDP flood | UDP flood | CRITICAL | block 120 s |
| ICMP flood (light) | ICMP flood | WARNING | rate limit 20 pkt/s |
| ICMP flood (heavy) | ICMP flood | CRITICAL | block 120 s |
| HTTP flood | HTTP/TCP flood | CRITICAL | block 120 s |

In enforcing mode the attacker saw 100% packet loss and HTTP timeouts, about
18,000 packets were dropped by the block rule, and the whitelisted Windows
client was unaffected.

![Dashboard during SYN flood](docs/screenshots/02-syn-flood-critical.png)
![iptables DROP counters](docs/screenshots/03-iptables-drop-counters.png)

Full report: [docs/DDoS_Mitigation_Report.pdf](docs/DDoS_Mitigation_Report.pdf)

## Limitations

- Lab scale: single attacker source, not a truly distributed attack
- Spoofed or many-source floods give alerts but no single IP to block
- One host cannot absorb large volumetric attacks; upstream filtering is needed
- Short baseline, thresholds mostly set by floor values
- IPv4 only; Scapy is not suited to very high packet rates

## Project structure

```
main.py  monitor.py  baseline.py  detection.py  mitigation.py
alerts.py  engine.py  dashboard.py  requirements.txt
data/    docs/
```

## License

MIT
