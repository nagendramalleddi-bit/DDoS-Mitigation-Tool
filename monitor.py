import csv, json, os, sys, time
from collections import Counter
from datetime import datetime
from scapy.all import sniff, get_if_addr, IP, TCP, UDP, ICMP
import signal

INTERFACE = "eth1"
WINDOW_SECONDS = 10
LOG = "data/traffic_log.csv"
FIELDS = ["session", "label", "window", "timestamp", "packets", "bytes", "tcp", "udp",
          "icmp", "other", "syn", "unique_sources", "pps", "top_source",
          "top_src_share", "top_port", "src_counts"]
class StopMonitor(Exception):
	pass

def _stop(signum, frame):
	raise StopMonitor()

def summarize(pkts, my_ip):
    c, src, ports, size = Counter(), Counter(), Counter(), 0
    for p in pkts:
        size += len(p)
        if IP not in p:
            c["other"] += 1
            continue
        if p[IP].src != my_ip:                 # ignore our own replies
            src[p[IP].src] += 1
        if TCP in p:
            c["tcp"] += 1; ports[p[TCP].dport] += 1
            if p[TCP].flags & 0x02 and not p[TCP].flags & 0x10:   # SYN without ACK
                c["syn"] += 1
        elif UDP in p:
            c["udp"] += 1; ports[p[UDP].dport] += 1
        elif ICMP in p:
            c["icmp"] += 1
        else:
            c["other"] += 1
    n = len(pkts)
    top = src.most_common(1)
    return {
        "packets": n, "bytes": size, "tcp": c["tcp"], "udp": c["udp"], "icmp": c["icmp"],
        "other": c["other"], "syn": c["syn"], "unique_sources": len(src),
        "pps": round(n / WINDOW_SECONDS, 2),
        "top_source": top[0][0] if top else "",
        "top_src_share": round(top[0][1] / max(sum(src.values()), 1), 2) if top else 0,
        "top_port": ports.most_common(1)[0][0] if ports else "",
        "src_counts": json.dumps(dict(src.most_common(5))),
    }

def run(label="live", on_window=None):
    os.makedirs("data", exist_ok=True)
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    my_ip = get_if_addr(INTERFACE)
    session = datetime.now().strftime("%Y%m%d_%H%M%S")
    new_file = not os.path.exists(LOG)
    print(f"[monitor] session={session} label={label} iface={INTERFACE} ip={my_ip}")
    window = 0
    try:
       with open(LOG, "a", newline="") as f:
           w = csv.DictWriter(f, fieldnames=FIELDS)
           if new_file:
               w.writeheader()
           while True:
               pkts = sniff(iface=INTERFACE, timeout=WINDOW_SECONDS, store=True)
               window += 1
               row = {"session": session, "label": label, "window": window,
                      "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                      **summarize(pkts, my_ip)}
               w.writerow(row); f.flush()
               print(f"[w{window}] pkts={row['packets']} syn={row['syn']} src={row['unique_sources']}")
               if on_window:
                   on_window(row)
    except StopMonitor:
       print("\n[monitor] stopped")

if __name__ == "__main__":
    run(sys.argv[1] if len(sys.argv) > 1 else "baseline")
