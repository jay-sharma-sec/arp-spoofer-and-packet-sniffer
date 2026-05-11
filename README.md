# 🛡️ ARP Sniffer & Spoofing Detector

A real-time network packet sniffer and ARP spoofing (Man-in-the-Middle) detection toolkit built with Python and Scapy, complete with an interactive browser-based dashboard.

> **Ethical Notice:** Use only on networks you own or have explicit written permission to monitor. Unauthorized packet capture may be illegal in your jurisdiction.

---

## 📁 Project Structure

```
.
├── sniffer.py                  # Core packet sniffer + ARP spoofing detector
├── arp_spoof_test.py           # ARP spoof simulator for lab testing
└── arp_sniffer_dashboard.html  # Real-time browser dashboard (simulation)
```

---

## ✨ Features

### `sniffer.py`
- Live packet capture on any network interface using **Scapy**
- Detects **ARP spoofing / Man-in-the-Middle attacks** by tracking IP→MAC bindings
- Supports protocol-level parsing: ARP, TCP, UDP, ICMP, DNS, HTTP
- Colour-coded terminal output with per-protocol tagging
- Periodic live statistics: packet counts, rates (pkt/s), elapsed time
- BPF filter support (e.g. `"arp"`, `"port 80"`)
- JSON report export with full ARP table and alert history
- Thread-safe design — stats printer runs in background

### `arp_spoof_test.py`
- Sends crafted ARP Reply packets to simulate a spoofing attack
- Configurable: target IP, spoof IP, fake MAC, interface, count, interval
- Use to verify your detector raises alerts correctly

### `arp_sniffer_dashboard.html`
- Browser-based live dashboard (no server required — open directly)
- Real-time packet log with protocol colour tags
- Live ARP table with SPOOFED/OK status badges
- Alert panel with timestamps
- Animated protocol distribution donut chart
- Packets-per-second sparkline graph
- Filter bar: ALL / ARP / TCP / UDP / DNS / ALERTS

---

## 🔧 Requirements

**Python 3.8+** and the following packages:

```bash
pip install scapy colorama tabulate
```

Root/administrator privileges are required for raw socket access.

---

## 🚀 How to Run

### 1. List available interfaces

```bash
sudo python sniffer.py --list-interfaces
```

### 2. Start the sniffer (basic)

```bash
sudo python sniffer.py
```

### 3. Start with common options

```bash
# Verbose output on a specific interface
sudo python sniffer.py -i eth0 -v

# ARP packets only
sudo python sniffer.py -f "arp"

# Capture 500 packets and save a JSON report
sudo python sniffer.py -c 500 -o report.json

# Print live stats every 10 seconds
sudo python sniffer.py --stats-interval 10
```

### 4. Simulate an ARP spoofing attack (in a second terminal)

```bash
sudo python arp_spoof_test.py \
    --target-ip 192.168.1.10 \
    --spoof-ip  192.168.1.1  \
    --iface     eth0
```

The sniffer will print an `⚠️ ARP SPOOFING DETECTED!` alert when the spoofed packet arrives.

### 5. Open the dashboard

Open `arp_sniffer_dashboard.html` directly in any browser — no server needed. It runs a built-in simulation so you can explore the UI immediately.

---

## ⚙️ CLI Reference

### `sniffer.py`

| Flag | Default | Description |
|------|---------|-------------|
| `-i`, `--interface` | system default | Network interface to sniff on |
| `-f`, `--filter` | none | BPF filter string |
| `-c`, `--count` | 0 (unlimited) | Number of packets to capture |
| `-v`, `--verbose` | off | Print every packet to stdout |
| `-o`, `--output` | none | Save JSON report to file |
| `--stats-interval` | 30 | Print stats every N seconds (0 to disable) |
| `--list-interfaces` | — | List interfaces and exit |

### `arp_spoof_test.py`

| Flag | Default | Description |
|------|---------|-------------|
| `--target-ip` | required | IP of the victim host |
| `--spoof-ip` | required | IP to impersonate (e.g. gateway) |
| `--iface` | `eth0` | Network interface to use |
| `--fake-mac` | `de:ad:be:ef:00:01` | Fake MAC address to advertise |
| `--count` | 5 | Number of ARP packets to send |
| `--interval` | 1.0 | Seconds between packets |

---

## 🧪 Example Lab Setup

1. Spin up two VMs (or use Docker) on an isolated network.
2. Run `sniffer.py` on VM 1.
3. Run `arp_spoof_test.py` on VM 2, pointing `--target-ip` at VM 1 and `--spoof-ip` at the gateway.
4. Watch the sniffer flag the attack in real time.

---

## 📄 Output: JSON Report

When run with `-o report.json`, the sniffer saves:

```json
{
  "capture_start": "...",
  "capture_end": "...",
  "statistics": { "total": 412, "arp": 18, "tcp": 301, ... },
  "arp_table": { "192.168.1.1": "aa:bb:cc:dd:ee:ff" },
  "arp_alerts": [
    {
      "time": "...",
      "ip": "192.168.1.1",
      "old_mac": "aa:bb:cc:dd:ee:ff",
      "new_mac": "de:ad:be:ef:00:01",
      "message": "ARP SPOOFING DETECTED! ..."
    }
  ]
}
```

---

## 🛠️ Tech Stack

- **Python 3** — core language
- **Scapy** — packet capture and crafting
- **Colorama** — terminal colour output
- **Tabulate** — formatted table output
- **HTML / CSS / Vanilla JS** — dashboard (zero dependencies)

---

## ⚖️ Legal & Ethical Use

This tool is intended for:
- Educational purposes and learning about network security
- Testing and validating your own detection systems in isolated lab environments
- Authorized security audits on networks you own or have written permission to test

**Never run this on a network without explicit authorization.**
