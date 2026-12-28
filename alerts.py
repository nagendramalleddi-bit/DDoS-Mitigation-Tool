# alerts.py
import csv, os
from datetime import datetime
LOG = "data/alerts.csv"
FIELDS = ["timestamp", "session", "window", "status", "attack", "packets", "exceeded", "offenders", "actions"]

def write(row, res, actions):
    new = not os.path.exists(LOG)
    with open(LOG, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new: w.writeheader()
        w.writerow({"timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "session": row["session"], "window": row["window"], "status": res["status"],
                    "attack": res["attack"], "packets": row["packets"],
                    "exceeded": ", ".join(res["exceeded"]),
                    "offenders": ", ".join(res["offenders"]), "actions": " | ".join(actions)})
    print(f"[ALERT] {res['status']} {res['attack']} offenders={res['offenders']} actions={actions}")
