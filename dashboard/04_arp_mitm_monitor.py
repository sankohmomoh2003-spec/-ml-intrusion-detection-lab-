"""
MITM (ARP spoofing) detector. CIC-IDS2017 contains NO man-in-the-middle traffic, so the ML model
cannot learn it from that dataset. This lightweight monitor complements the model:

  * keeps an IP -> MAC table learned from ARP replies
  * alerts when a known IP suddenly answers from a different MAC (classic ARP poisoning)
  * alerts when the gateway's MAC differs from the one you pinned with --gateway-mac
  * alerts on bursts of unsolicited ARP replies (spoofing tools send them continuously)

Usage (needs root):
    sudo python 04_arp_mitm_monitor.py -i eth0 --gateway-ip 192.168.56.1 --gateway-mac aa:bb:cc:dd:ee:ff
"""
import argparse
import json
import time
from collections import defaultdict, deque
from datetime import datetime

from scapy.all import ARP, sniff


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--iface", required=True)
    ap.add_argument("--gateway-ip")
    ap.add_argument("--gateway-mac")
    ap.add_argument("--burst", type=int, default=20, help="ARP replies from one MAC within --window = alert")
    ap.add_argument("--window", type=int, default=10)
    ap.add_argument("--alert-log", default="alerts.jsonl")
    args = ap.parse_args()

    table = {}
    if args.gateway_ip and args.gateway_mac:
        table[args.gateway_ip] = args.gateway_mac.lower()
    replies = defaultdict(deque)

    def alert(kind, **info):
        rec = {"time": datetime.now().isoformat(timespec="seconds"), "attack": kind, **info}
        print(f"\033[91m[ALERT] {rec}\033[0m")
        with open(args.alert_log, "a") as f:
            f.write(json.dumps(rec) + "\n")

    def handle(pkt):
        if ARP not in pkt or pkt[ARP].op != 2:      # only ARP replies ("is-at")
            return
        ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc.lower()
        now = time.time()
        q = replies[mac]; q.append(now)
        while q and now - q[0] > args.window:
            q.popleft()
        if len(q) == args.burst:
            alert("MITM-ARP-Flood", mac=mac, replies=len(q), window_s=args.window)
        known = table.get(ip)
        if known is None:
            table[ip] = mac
        elif known != mac:
            alert("MITM-ARP-Spoofing", ip=ip, expected_mac=known, seen_mac=mac,
                  gateway=(ip == args.gateway_ip))

    print(f"Watching ARP on {args.iface} ...")
    sniff(iface=args.iface, filter="arp", prn=handle, store=False)


if __name__ == "__main__":
    main()
