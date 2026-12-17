"""Streamlit dashboard: device status, 'mark compromised' control, security events, blocked attempts, telemetry."""
import json, time
from pathlib import Path

import pandas as pd
import streamlit as st

from ztmqtt.common import (db, get_setting, load_inventory, log_event, seed_devices, set_setting, set_status)

st.set_page_config(page_title="Zero-Trust MQTT", layout="wide")
conn = db(); seed_devices(conn, load_inventory())
st.title("Zero-Trust Secure MQTT Framework")


def q(sql, args=()):
    return pd.read_sql_query(sql, conn, params=args)


@st.fragment(run_every=2)
def live():
    now = time.time()
    mode, bench = get_setting(conn, "policy_mode"), get_setting(conn, "benchmark_plain") == "1"
    c1, c2, c3 = st.columns(3)
    new_mode = c1.radio("Network policy", ["zero_trust", "flat"], index=0 if mode == "zero_trust" else 1, horizontal=True,
                        help="flat = no firewall restrictions (baseline for the before/after experiment)")
    if new_mode != mode:
        set_setting(conn, "policy_mode", new_mode); log_event(conn, "dashboard", "setting", f"policy_mode={new_mode}"); st.rerun()
    nb = c2.toggle("Benchmark: allow plain MQTT (1883) for monitor", value=bench)
    if nb != bench:
        set_setting(conn, "benchmark_plain", "1" if nb else "0"); log_event(conn, "dashboard", "setting", f"benchmark_plain={nb}"); st.rerun()
    ev = q("SELECT * FROM events ORDER BY id DESC LIMIT 500")
    c3.metric("Blocked-packet events", int((ev.category == "blocked").sum()) if len(ev) else 0)

    st.subheader("Devices")
    devs = q("SELECT * FROM devices ORDER BY name")
    for _, d in devs.iterrows():
        a, b, c, e, f = st.columns([2, 1.2, 1.5, 1.6, 1.5])
        a.markdown(f"**{d['name']}**  \n`{d['ip']}`")
        b.write(d["role"])
        online = d["last_seen"] and now - d["last_seen"] < 10
        c.write(("🟢 online" if online else "⚪ no heartbeat") if d["role"] not in ("broker", "logger") else "—")
        e.write("🔴 QUARANTINED" if d["status"] == "compromised" else "✅ normal")
        if d["role"] in ("sensor", "camera", "actuator", "monitor"):
            if d["status"] == "normal":
                if f.button("Mark compromised", key="c_" + d["name"]):
                    set_status(conn, d["name"], "compromised"); st.rerun()
            elif f.button("Restore", key="r_" + d["name"]):
                set_status(conn, d["name"], "normal"); st.rerun()

    t1, t2, t3, t4 = st.tabs(["Security events", "Blocked attempts", "Telemetry", "Active firewall ruleset"])
    with t1:
        sec = ev[ev.category.isin(["auth_failed", "acl_denied", "blocked", "status_change", "enforced", "restored",
                                   "policy_applied", "setting", "tls_error", "error"])]
        st.dataframe(sec.assign(time=pd.to_datetime(sec.ts, unit="s")).drop(columns=["id", "ts"]) if len(sec) else sec,
                     use_container_width=True, hide_index=True)
    with t2:
        bl = q("SELECT device, message, COUNT(*) AS times FROM events WHERE category='blocked' GROUP BY message ORDER BY MAX(id) DESC LIMIT 50")
        st.dataframe(bl, use_container_width=True, hide_index=True)
    with t3:
        tel = q("SELECT ts,device,topic,payload FROM telemetry ORDER BY id DESC LIMIT 200")
        temps = [(r.ts, json.loads(r.payload).get("temp")) for r in tel.itertuples() if r.device == "sensor_A" or "sensor_A" in r.topic]
        temps = [(t, v) for t, v in temps if v is not None]
        if temps:
            df = pd.DataFrame(temps, columns=["ts", "temp"])
            df["ts"] = pd.to_datetime(df["ts"], unit="s")
            st.line_chart(df.set_index("ts").sort_index())
        st.dataframe(tel.head(30), use_container_width=True, hide_index=True)
    with t4:
        p = Path("/app/data/ruleset.nft")
        st.code(p.read_text() if p.exists() else "(not generated yet)", language="text")


live()
