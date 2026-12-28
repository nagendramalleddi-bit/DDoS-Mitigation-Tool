import importlib, json, os
from collections import Counter

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from streamlit_autorefresh import st_autorefresh

st.set_page_config(page_title="DDoS Mitigation Tool", layout="wide")
st_autorefresh(interval=5000, key="live_refresh")

TRAFFIC, ALERTS, MITIG, BASE = ("data/traffic_log.csv", "data/alerts.csv",
                                "data/mitigation_log.csv", "data/baseline.json")
COLORS = {"NORMAL": "#2ecc71", "WARNING": "#f39c12", "CRITICAL": "#e74c3c"}


def load(path):
    if os.path.exists(path) and os.path.getsize(path) > 0:
        try:
            return pd.read_csv(path)
        except Exception:          # file being written at this moment
            return pd.DataFrame()
    return pd.DataFrame()


st.title("DDoS Mitigation Tool - Live Dashboard")

if not os.path.exists(BASE):
    st.error("No baseline found. Run: sudo python monitor.py baseline, then python baseline.py")
    st.stop()

import detection
importlib.reload(detection)            # pick up a rebuilt baseline
baseline = json.load(open(BASE))

traffic = load(TRAFFIC)
alerts = load(ALERTS)
mitig = load(MITIG)

if traffic.empty:
    st.info("Waiting for traffic data. Start the engine: sudo python engine.py")
    st.stop()

# ---------- sidebar filters ----------
st.sidebar.header("Filters")
labels = sorted(traffic["label"].unique())
label = st.sidebar.selectbox("Data type", labels, index=labels.index("live") if "live" in labels else 0)
sessions = sorted(traffic[traffic.label == label]["session"].unique(), reverse=True)
session = st.sidebar.selectbox("Session", ["All"] + [str(s) for s in sessions],
                               index=1 if sessions else 0)
last_n = st.sidebar.slider("Show last N windows", 20, 500, 120)

df = traffic[traffic.label == label].copy()
if session != "All":
    df = df[df.session.astype(str) == session]
df = df.tail(last_n).copy()
if df.empty:
    st.warning("No windows for this selection yet.")
    st.stop()

df["timestamp"] = pd.to_datetime(df["timestamp"])
df["src_counts"] = df["src_counts"].fillna("{}")
results = df.apply(lambda r: detection.analyze(r), axis=1)
df["status"] = [r["status"] for r in results]
df["attack"] = [r["attack"] for r in results]
df["exceeded"] = [", ".join(r["exceeded"]) for r in results]

# ---------- status banner ----------
latest = df.iloc[-1]
banner = f"Latest window #{int(latest.window)}: {latest.status}"
if latest.status != "NORMAL":
    banner += f" - {latest.attack}"
{"NORMAL": st.success, "WARNING": st.warning, "CRITICAL": st.error}[latest.status](banner)

# ---------- active mitigations ----------
active = pd.DataFrame()
dry = None
if not mitig.empty:
    last_action = mitig.sort_values("timestamp").groupby("ip").tail(1)
    active = last_action[last_action.action.str.startswith(("blocked", "rate-limited"))]
    dry = bool(mitig.iloc[-1]["dry_run"])

# ---------- KPIs ----------
c = st.columns(7)
c[0].metric("Total packets", f"{int(df.packets.sum()):,}")
c[1].metric("Avg packets/sec", f"{df.pps.mean():.1f}")
c[2].metric("Windows", len(df))
c[3].metric("Normal", int((df.status == "NORMAL").sum()))
c[4].metric("Warning", int((df.status == "WARNING").sum()))
c[5].metric("Critical", int((df.status == "CRITICAL").sum()))
c[6].metric("Active mitigations", len(active))
if dry is not None:
    st.caption("Mitigation mode: **DRY-RUN (simulated)**" if dry else "Mitigation mode: **ENFORCING (iptables)**")

# ---------- charts ----------
left, right = st.columns(2)

fig = px.line(df, x="timestamp", y="pps", title="Packets per second (dashed = threshold)")
fig.add_hline(y=baseline["pps"]["threshold"], line_dash="dash", line_color="red")
bad = df[df.status != "NORMAL"]
fig.add_trace(go.Scatter(x=bad.timestamp, y=bad.pps, mode="markers", name="anomaly",
                         marker=dict(size=11, color=bad.status.map(COLORS))))
left.plotly_chart(fig, use_container_width=True)

fig = px.bar(df, x="timestamp", y=["tcp", "udp", "icmp", "other"], title="Protocol mix per window")
right.plotly_chart(fig, use_container_width=True)

left2, right2 = st.columns(2)
fig = px.line(df, x="timestamp", y="syn", title="SYN packets per window (dashed = threshold)")
fig.add_hline(y=baseline["syn"]["threshold"], line_dash="dash", line_color="red")
left2.plotly_chart(fig, use_container_width=True)

src_total = Counter()
for s in df["src_counts"]:
    try:
        src_total.update(json.loads(s))
    except Exception:
        pass
if src_total:
    top = pd.DataFrame(src_total.most_common(8), columns=["source_ip", "packets"])
    right2.plotly_chart(px.bar(top, x="source_ip", y="packets", title="Top source IPs"),
                        use_container_width=True)

pie = df.status.value_counts().reset_index()
pie.columns = ["status", "count"]
st.plotly_chart(px.pie(pie, names="status", values="count", color="status",
                       color_discrete_map=COLORS, title="Window status distribution"),
                use_container_width=True)

# ---------- tables ----------
st.subheader("Active mitigations")
if active.empty:
    st.write("None")
else:
    st.dataframe(active[["timestamp", "ip", "action", "reason", "dry_run"]], use_container_width=True)

st.subheader("Security alerts")
if alerts.empty:
    st.write("No alerts yet.")
else:
    a = alerts if session == "All" else alerts[alerts.session.astype(str) == session]
    st.dataframe(a.sort_values("timestamp", ascending=False), use_container_width=True)

st.subheader("Mitigation log")
if mitig.empty:
    st.write("No mitigation actions yet.")
else:
    st.dataframe(mitig.sort_values("timestamp", ascending=False), use_container_width=True)

with st.expander("Traffic records"):
    cols = ["window", "timestamp", "packets", "pps", "tcp", "udp", "icmp", "syn",
            "unique_sources", "top_source", "status", "attack", "exceeded"]
    st.dataframe(df[cols].sort_values("window", ascending=False), use_container_width=True)

with st.expander("Baseline thresholds"):
    st.dataframe(pd.DataFrame(baseline).T, use_container_width=True)
