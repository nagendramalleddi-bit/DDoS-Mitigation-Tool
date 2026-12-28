# baseline.py
import json, pandas as pd
METRICS = ["packets", "bytes", "pps", "tcp", "udp", "icmp", "other", "syn", "unique_sources"]
FLOORS = {"packets": 100, "bytes": 20000, "pps": 10, "tcp": 60, "udp": 30,
          "icmp": 60, "other": 30, "syn": 40, "unique_sources": 5}   # avoid zero thresholds

df = pd.read_csv("data/traffic_log.csv")
df = df[df.label == "baseline"]
out = {}
for m in METRICS:
    mean, std, p95 = df[m].mean(), df[m].std(ddof=0), df[m].quantile(0.95)
    out[m] = {"mean": round(mean, 2), "std": round(std, 2), "p95": round(p95, 2),
              "threshold": round(max(mean + 3 * std, p95, FLOORS[m]), 2)}
json.dump(out, open("data/baseline.json", "w"), indent=2)
print(f"Baseline built from {len(df)} windows"); print(json.dumps(out, indent=2))
