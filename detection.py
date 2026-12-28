import json
B = json.load(open("data/baseline.json"))

def analyze(row):
    exceeded = [m for m, v in B.items() if float(row[m]) > v["threshold"]]
    ratio = max([float(row[m]) / v["threshold"] for m, v in B.items() if m in exceeded], default=0)
    if not exceeded:
        status = "NORMAL"
    elif ratio >= 8:
        status = "CRITICAL"
    else:
        status = "WARNING"

    attack = "none"
    if status != "NORMAL":
        tcp, syn, pk = float(row["tcp"]), float(row["syn"]), max(float(row["packets"]), 1)
        if "syn" in exceeded and syn > 0.3 * tcp:   attack = "SYN flood"
        elif "udp" in exceeded and float(row["udp"]) > 0.5 * pk:  attack = "UDP flood"
        elif "icmp" in exceeded and float(row["icmp"]) > 0.5 * pk: attack = "ICMP flood"
        elif "tcp" in exceeded:                      attack = "HTTP/TCP flood"
        else:                                        attack = "unusual traffic"

    srcs = json.loads(row["src_counts"] or "{}")
    total = max(sum(srcs.values()), 1)
    offenders = [ip for ip, n in srcs.items() if n / total >= 0.3] if status != "NORMAL" else []
    return {"status": status, "exceeded": exceeded, "attack": attack,
            "offenders": offenders, "ratio": round(ratio, 1)}
