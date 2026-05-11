#!/usr/bin/env python3
"""
Advanced Packet Sniffer + ARP Spoofing Detector
================================================
Captures network packets in real-time, monitors IP-to-MAC mappings,
and detects ARP spoofing / Man-in-the-Middle attacks using Scapy.

ETHICAL NOTICE:
    Run only on networks you own or have explicit permission to monitor.
    Unauthorized packet capture may be illegal.

Requirements:
    pip install scapy colorama tabulate
    Run as root/administrator for raw socket access.
"""

import sys
import time
import json
import signal
import logging
import argparse
import threading
from datetime import datetime
from collections import defaultdict
from typing import Dict, Optional

try:
    from scapy.all import (
        sniff, ARP, IP, TCP, UDP, ICMP, DNS, Ether,
        get_if_list, conf
    )
    from scapy.layers.http import HTTPRequest, HTTPResponse
except ImportError:
    print("[ERROR] Scapy not installed. Run: pip install scapy")
    sys.exit(1)

try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    class Fore:
        RED = GREEN = YELLOW = CYAN = MAGENTA = WHITE = BLUE = ""
    class Style:
        BRIGHT = RESET_ALL = DIM = ""

try:
    from tabulate import tabulate
    HAS_TABULATE = True
except ImportError:
    HAS_TABULATE = False

# ─────────────────────────────────────────────
# Logging setup
# ─────────────────────────────────────────────
LOG_FILE = "sniffer.log"
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(sys.stdout)
    ]
)
logger = logging.getLogger("ARPSniffer")


# ─────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────
BANNER = f"""
{Fore.CYAN}{Style.BRIGHT}
╔══════════════════════════════════════════════════════════╗
║    Advanced Packet Sniffer + ARP Spoofing Detector       ║
╚══════════════════════════════════════════════════════════╝
{Style.RESET_ALL}"""

ALERT_ICON = "⚠️ " if sys.platform != "win32" else "[ALERT]"
INFO_ICON  = "ℹ️ " if sys.platform != "win32" else "[INFO]"
PKT_ICON   = "📦 " if sys.platform != "win32" else "[PKT]"


# ─────────────────────────────────────────────
# ARP Table: tracks IP → MAC mappings
# ─────────────────────────────────────────────
class ARPTable:
    """Thread-safe ARP cache for spoofing detection."""

    def __init__(self):
        self._table: Dict[str, str] = {}          # ip → mac
        self._lock = threading.Lock()
        self._alerts: list = []

    def check_and_update(self, ip: str, mac: str) -> Optional[str]:
        """
        Update the ARP table. Returns a conflict description if spoofing
        is detected, else None.
        """
        mac = mac.lower()
        with self._lock:
            existing_mac = self._table.get(ip)
            if existing_mac is None:
                self._table[ip] = mac
                return None
            if existing_mac != mac:
                alert = (
                    f"ARP SPOOFING DETECTED! "
                    f"IP {ip} was {existing_mac}, now claims to be {mac}"
                )
                self._alerts.append({
                    "time": datetime.now().isoformat(),
                    "ip": ip,
                    "old_mac": existing_mac,
                    "new_mac": mac,
                    "message": alert
                })
                self._table[ip] = mac  # update to latest
                return alert
            return None

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._table)

    def alerts(self) -> list:
        with self._lock:
            return list(self._alerts)

    def display(self):
        table = self.snapshot()
        if not table:
            print(f"{Fore.YELLOW}  ARP table is empty.{Style.RESET_ALL}")
            return
        rows = [[ip, mac] for ip, mac in sorted(table.items())]
        if HAS_TABULATE:
            print(tabulate(rows, headers=["IP Address", "MAC Address"],
                           tablefmt="rounded_outline"))
        else:
            print(f"{'IP Address':<20} {'MAC Address'}")
            print("─" * 40)
            for ip, mac in rows:
                print(f"{ip:<20} {mac}")


# ─────────────────────────────────────────────
# Statistics tracker
# ─────────────────────────────────────────────
class Stats:
    def __init__(self):
        self._lock = threading.Lock()
        self.total = 0
        self.arp   = 0
        self.tcp   = 0
        self.udp   = 0
        self.icmp  = 0
        self.dns   = 0
        self.http  = 0
        self.other = 0
        self.alerts = 0
        self.start_time = time.time()

    def inc(self, field: str):
        with self._lock:
            self.total += 1
            setattr(self, field, getattr(self, field) + 1)

    def display(self):
        elapsed = time.time() - self.start_time
        rate = self.total / elapsed if elapsed > 0 else 0
        print(f"\n{Fore.CYAN}{Style.BRIGHT}  ── Capture Statistics ──{Style.RESET_ALL}")
        rows = [
            ["Total Packets",  self.total],
            ["ARP",            self.arp],
            ["TCP",            self.tcp],
            ["UDP",            self.udp],
            ["ICMP",           self.icmp],
            ["DNS",            self.dns],
            ["HTTP",           self.http],
            ["Other",          self.other],
            ["ARP Alerts",     self.alerts],
            ["Elapsed (s)",    f"{elapsed:.1f}"],
            ["Pkt/sec",        f"{rate:.2f}"],
        ]
        if HAS_TABULATE:
            print(tabulate(rows, headers=["Metric", "Count"],
                           tablefmt="rounded_outline"))
        else:
            for k, v in rows:
                print(f"  {k:<20} {v}")


# ─────────────────────────────────────────────
# Packet Sniffer Core
# ─────────────────────────────────────────────
class PacketSniffer:
    def __init__(self, args):
        self.args       = args
        self.arp_table  = ARPTable()
        self.stats      = Stats()
        self._stop_evt  = threading.Event()
        self._pcap_log  = []          # list of dicts for JSON export
        self._lock      = threading.Lock()

    # ── ARP handler ──────────────────────────
    def _handle_arp(self, pkt):
        arp = pkt[ARP]
        op  = "Request" if arp.op == 1 else "Reply"
        src_ip  = arp.psrc
        src_mac = arp.hwsrc
        dst_ip  = arp.pdst

        if self.args.verbose or arp.op == 2:  # always show replies
            print(
                f"{Fore.BLUE}{PKT_ICON}ARP {op:<8}{Style.RESET_ALL}  "
                f"{src_ip} ({src_mac})  →  {dst_ip}"
            )

        self.stats.inc("arp")

        if arp.op == 2:  # ARP reply carries IP→MAC binding
            alert = self.arp_table.check_and_update(src_ip, src_mac)
            if alert:
                self.stats.alerts += 1
                print(f"\n{Fore.RED}{Style.BRIGHT}{ALERT_ICON} {alert}{Style.RESET_ALL}\n")
                logger.warning(alert)

    # ── IP handler ───────────────────────────
    def _handle_ip(self, pkt):
        ip   = pkt[IP]
        src  = ip.src
        dst  = ip.dst
        proto = ip.proto

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            sport, dport = tcp.sport, tcp.dport
            flags = tcp.sprintf("%TCP.flags%")

            # HTTP detection
            if pkt.haslayer(HTTPRequest):
                method = pkt[HTTPRequest].Method.decode(errors="replace")
                host   = pkt[HTTPRequest].Host.decode(errors="replace")
                path   = pkt[HTTPRequest].Path.decode(errors="replace")
                if self.args.verbose:
                    print(f"{Fore.GREEN}{PKT_ICON}HTTP REQ{Style.RESET_ALL}  "
                          f"{src} → {dst}  {method} {host}{path}")
                self.stats.inc("http")
            elif self.args.verbose:
                print(f"{Fore.WHITE}{PKT_ICON}TCP{Style.RESET_ALL}     "
                      f"{src}:{sport} → {dst}:{dport}  [{flags}]")
            self.stats.inc("tcp")

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            sport, dport = udp.sport, udp.dport
            if pkt.haslayer(DNS):
                dns = pkt[DNS]
                if dns.qr == 0 and dns.qd:   # query
                    qname = dns.qd.qname.decode(errors="replace").rstrip(".")
                    if self.args.verbose:
                        print(f"{Fore.MAGENTA}{PKT_ICON}DNS  Q{Style.RESET_ALL}   "
                              f"{src} → {qname}")
                elif dns.qr == 1 and dns.an:  # response
                    answers = []
                    a = dns.an
                    while a:
                        answers.append(str(a.rdata))
                        a = a.payload if a.payload and hasattr(a.payload, "rdata") else None
                    if self.args.verbose:
                        print(f"{Fore.MAGENTA}{PKT_ICON}DNS  A{Style.RESET_ALL}   "
                              f"{src} → {', '.join(answers)}")
                self.stats.inc("dns")
            elif self.args.verbose:
                print(f"{Fore.WHITE}{PKT_ICON}UDP{Style.RESET_ALL}     "
                      f"{src}:{sport} → {dst}:{dport}")
            self.stats.inc("udp")

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            if self.args.verbose:
                print(f"{Fore.CYAN}{PKT_ICON}ICMP{Style.RESET_ALL}    "
                      f"{src} → {dst}  type={icmp.type}")
            self.stats.inc("icmp")

        else:
            self.stats.inc("other")

    # ── Main packet callback ─────────────────
    def _process(self, pkt):
        self.stats.total += 1

        # Store for pcap export
        if self.args.output:
            with self._lock:
                self._pcap_log.append({
                    "time": datetime.now().isoformat(),
                    "summary": pkt.summary()
                })

        if pkt.haslayer(ARP):
            self._handle_arp(pkt)
        elif pkt.haslayer(IP):
            self._handle_ip(pkt)
        else:
            self.stats.inc("other")

    # ── Periodic stats printer ───────────────
    def _stats_printer(self, interval: int):
        while not self._stop_evt.wait(interval):
            print(f"\n{Fore.YELLOW}{'─'*60}{Style.RESET_ALL}")
            self.stats.display()
            self.arp_table.display()
            print(f"{Fore.YELLOW}{'─'*60}{Style.RESET_ALL}\n")

    # ── Signal handler ───────────────────────
    def _on_exit(self, *_):
        print(f"\n{Fore.YELLOW}{INFO_ICON}Stopping capture…{Style.RESET_ALL}")
        self._stop_evt.set()

    # ── Save JSON report ─────────────────────
    def _save_report(self):
        report = {
            "capture_start": datetime.fromtimestamp(self.stats.start_time).isoformat(),
            "capture_end":   datetime.now().isoformat(),
            "statistics": {
                "total":  self.stats.total,
                "arp":    self.stats.arp,
                "tcp":    self.stats.tcp,
                "udp":    self.stats.udp,
                "icmp":   self.stats.icmp,
                "dns":    self.stats.dns,
                "http":   self.stats.http,
                "other":  self.stats.other,
                "alerts": self.stats.alerts,
            },
            "arp_table":  self.arp_table.snapshot(),
            "arp_alerts": self.arp_table.alerts(),
            "packets":    self._pcap_log if self.args.output else [],
        }
        fname = self.args.output or "sniffer_report.json"
        with open(fname, "w") as f:
            json.dump(report, f, indent=2)
        print(f"{Fore.GREEN}{INFO_ICON}Report saved → {fname}{Style.RESET_ALL}")

    # ── Main run ─────────────────────────────
    def run(self):
        signal.signal(signal.SIGINT,  self._on_exit)
        signal.signal(signal.SIGTERM, self._on_exit)

        print(BANNER)

        iface = self.args.interface or conf.iface
        print(f"{Fore.CYAN}{INFO_ICON}Interface : {iface}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{INFO_ICON}BPF Filter: {self.args.filter or 'None'}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{INFO_ICON}Verbose   : {self.args.verbose}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{INFO_ICON}Count     : {self.args.count or '∞'}{Style.RESET_ALL}\n")

        # Background stats thread
        if self.args.stats_interval > 0:
            t = threading.Thread(
                target=self._stats_printer,
                args=(self.args.stats_interval,),
                daemon=True
            )
            t.start()

        try:
            sniff(
                iface=iface,
                filter=self.args.filter or "",
                prn=self._process,
                count=self.args.count or 0,
                store=False,
                stop_filter=lambda _: self._stop_evt.is_set()
            )
        except PermissionError:
            print(f"{Fore.RED}[ERROR] Permission denied. Run as root/administrator.{Style.RESET_ALL}")
            sys.exit(1)
        except OSError as e:
            print(f"{Fore.RED}[ERROR] {e}{Style.RESET_ALL}")
            sys.exit(1)
        finally:
            self._stop_evt.set()
            print(f"\n{Fore.YELLOW}{'═'*60}{Style.RESET_ALL}")
            self.stats.display()
            print(f"\n{Fore.CYAN}Final ARP Table:{Style.RESET_ALL}")
            self.arp_table.display()

            alerts = self.arp_table.alerts()
            if alerts:
                print(f"\n{Fore.RED}{Style.BRIGHT}{'═'*60}")
                print(f"  {len(alerts)} ARP SPOOFING ALERT(S) RECORDED:")
                for a in alerts:
                    print(f"  [{a['time']}] {a['message']}")
                print(f"{'═'*60}{Style.RESET_ALL}")
            else:
                print(f"\n{Fore.GREEN}{INFO_ICON}No ARP spoofing detected.{Style.RESET_ALL}")

            self._save_report()


# ─────────────────────────────────────────────
# CLI entry point
# ─────────────────────────────────────────────
def parse_args():
    p = argparse.ArgumentParser(
        description="Advanced Packet Sniffer + ARP Spoofing Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python sniffer.py                          # default interface, all packets
  sudo python sniffer.py -i eth0 -v              # verbose on eth0
  sudo python sniffer.py -f "arp or port 80"     # BPF filter
  sudo python sniffer.py -c 500 -o report.json   # capture 500 pkts, save JSON
  sudo python sniffer.py --stats-interval 10     # print stats every 10 s
        """
    )
    p.add_argument("-i", "--interface",     help="Network interface (default: system default)")
    p.add_argument("-f", "--filter",        help="BPF filter string (e.g. 'arp', 'port 80')")
    p.add_argument("-c", "--count",         type=int, default=0,
                   help="Number of packets to capture (0 = unlimited)")
    p.add_argument("-v", "--verbose",       action="store_true",
                   help="Print every packet to stdout")
    p.add_argument("-o", "--output",        help="Save JSON report to this file")
    p.add_argument("--stats-interval",     type=int, default=30,
                   help="Print live stats every N seconds (0 to disable, default 30)")
    p.add_argument("--list-interfaces",    action="store_true",
                   help="List available network interfaces and exit")
    return p.parse_args()


def main():
    args = parse_args()

    if args.list_interfaces:
        ifaces = get_if_list()
        print(f"\n{Fore.CYAN}Available Interfaces:{Style.RESET_ALL}")
        for i in ifaces:
            print(f"  • {i}")
        sys.exit(0)

    sniffer = PacketSniffer(args)
    sniffer.run()


if __name__ == "__main__":
    main()