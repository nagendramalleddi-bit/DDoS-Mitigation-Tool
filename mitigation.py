import csv, os, subprocess, time
from datetime import datetime

DRY_RUN = True                       # set False only after the dry-run tests look right
WHITELIST = {"192.168.10.1", "192.168.10.2", "192.168.10.3", "192.168.10.4", "127.0.0.1"}
CHAIN = "DDOS_MITIGATION"
BLOCK_TTL = 120                      # seconds
MAX_STRIKES = 3
LOG = "data/mitigation_log.csv"
strikes, limited, blocked = {}, set(), {}      # blocked: ip -> expiry time

def ipt(*args):
    cmd = ["iptables", *args]
    if DRY_RUN:
        print("[dry-run]", " ".join(cmd)); return
    subprocess.run(cmd, check=False)

def log(ip, action, reason):
    new = not os.path.exists(LOG)
    with open(LOG, "a", newline="") as f:
        w = csv.writer(f)
        if new: w.writerow(["timestamp", "ip", "action", "reason", "dry_run"])
        w.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ip, action, reason, DRY_RUN])

def setup():
    ipt("-N", CHAIN)
    ipt("-C", "INPUT", "-j", CHAIN) if not DRY_RUN and subprocess.run(
        ["iptables", "-C", "INPUT", "-j", CHAIN], capture_output=True).returncode == 0 else ipt("-I", "INPUT", "1", "-j", CHAIN)
    for ip in WHITELIST:
        ipt("-A", CHAIN, "-s", ip, "-j", "RETURN")

def rate_limit(ip):
    if ip in limited: return "already limited"
    ipt("-A", CHAIN, "-s", ip, "-m", "hashlimit", "--hashlimit-above", "20/sec",
        "--hashlimit-burst", "40", "--hashlimit-mode", "srcip", "--hashlimit-name", "ddos_rl", "-j", "DROP")
    limited.add(ip); return "rate-limited 20 pkt/s"

def block(ip):
    ipt("-I", CHAIN, str(len(WHITELIST) + 1), "-s", ip, "-j", "DROP")
    blocked[ip] = time.time() + BLOCK_TTL; return f"blocked for {BLOCK_TTL}s"

def expire():
    for ip, t in list(blocked.items()):
        if time.time() > t:
            ipt("-D", CHAIN, "-s", ip, "-j", "DROP"); del blocked[ip]; strikes[ip] = 0
            log(ip, "unblocked", "ttl expired")

def respond(res):
    expire(); actions = []
    for ip in res["offenders"]:
        if ip in WHITELIST: continue
        if ip in blocked:
            actions.append(f"{ip}: already blocked")
            continue
        strikes[ip] = strikes.get(ip, 0) + 1
        if res["status"] == "CRITICAL" or strikes[ip] >= MAX_STRIKES:
            a = block(ip)
        else:
            a = rate_limit(ip)
        log(ip, a, f"{res['attack']} ({res['status']})"); actions.append(f"{ip}: {a}")
    return actions

def cleanup():
    ipt("-D", "INPUT", "-j", CHAIN)
    ipt("-F", CHAIN)
    ipt("-X", CHAIN)
    blocked.clear(); limited.clear()
