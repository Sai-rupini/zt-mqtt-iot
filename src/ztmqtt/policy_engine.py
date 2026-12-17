"""Zero Trust policy engine. Runs inside the `gateway` container (the only router between device segments).

Loop (every 0.25 s):
  1. read device statuses + settings from SQLite (the dashboard / CLI write them)
  2. if anything changed -> build nftables ruleset -> apply atomically -> flush conntrack -> log enforcement time
  3. every 2 s read the nft counters and log every NEW blocked attempt as an event
Set ZT_DRY_RUN=1 to skip the real `nft` call (useful for development on a machine without nftables).
"""
import json, os, subprocess, sys, time
from pathlib import Path

from .common import (db, get_setting, load_inventory, load_policies, log_event, seed_devices)
from .nft import build_ruleset

DRY = os.environ.get("ZT_DRY_RUN") == "1"
RULESET_FILE = Path(os.environ.get("ZT_RULESET_FILE", "/app/data/ruleset.nft"))
POLL, COUNTER_EVERY = 0.25, 2.0


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def apply_ruleset(text):
    RULESET_FILE.parent.mkdir(parents=True, exist_ok=True)
    RULESET_FILE.write_text(text)
    if DRY:
        return True, "dry-run"
    r = run(["nft", "-f", str(RULESET_FILE)])
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def flush_conntrack(ips):
    if DRY:
        return
    for ip in ips:                                   # kill already-established sessions of changed devices
        run(["conntrack", "-D", "-s", ip])
        run(["conntrack", "-D", "-d", ip])


def read_counters():
    if DRY:
        return {}
    r = run(["nft", "-j", "list", "counters", "table", "inet", "ztfw"])
    if r.returncode != 0:
        return {}
    out = {}
    for item in json.loads(r.stdout).get("nftables", []):
        c = item.get("counter")
        if c:
            out[c["name"]] = c["packets"]
    return out


def harvest(conn, baseline):
    """Log new blocked packets since the last harvest; returns updated baseline."""
    now = read_counters()
    for name, pk in now.items():
        delta = pk - baseline.get(name, 0)
        if delta > 0 and name.startswith("blk_") and name != "blk_unmatched":
            src, _, dst = name[4:].partition("__")
            log_event(conn, "firewall", "blocked", f"BLOCKED {src} -> {dst} ({delta} packets)",
                      device=src if src != "any" else dst, severity="warning")
        elif delta > 0 and name == "blk_unmatched":
            log_event(conn, "firewall", "blocked", f"BLOCKED unmatched traffic ({delta} packets)", severity="warning")
    return now


def main():
    inv, pol = load_inventory(), load_policies()
    conn = db()
    seed_devices(conn, inv)
    log_event(conn, "policy_engine", "startup", f"policy engine started (dry_run={DRY})")
    last_sig, baseline, last_harvest = None, {}, 0.0
    acked = {}                                       # device -> status_changed_at already reported
    while True:
        try:
            rows = conn.execute("SELECT name,status,status_changed_at FROM devices").fetchall()
            status = {r["name"]: r["status"] for r in rows}
            mode = get_setting(conn, "policy_mode")
            bench = get_setting(conn, "benchmark_plain") == "1"
            sig = (mode, bench, tuple(sorted(status.items())))
            if sig != last_sig:
                baseline = harvest(conn, baseline)   # don't lose counts when the table is replaced
                t0 = time.time()
                ok, msg = apply_ruleset(build_ruleset(inv, pol, status, mode, bench))
                changed = [inv["devices"][r["name"]]["ip"] for r in rows
                           if r["status_changed_at"] and acked.get(r["name"]) != r["status_changed_at"]
                           and r["name"] in inv["devices"]]
                flush_conntrack(changed)
                baseline, last_sig = {}, sig
                if not ok:
                    log_event(conn, "policy_engine", "error", f"nft apply failed: {msg}", severity="error")
                else:
                    log_event(conn, "policy_engine", "policy_applied",
                              f"ruleset applied: mode={mode}, benchmark_plain={bench}, "
                              f"compromised={[n for n, s in status.items() if s == 'compromised']} "
                              f"({(time.time() - t0) * 1000:.0f} ms to apply)")
                    for r in rows:                   # report enforcement latency per status change
                        ca = r["status_changed_at"]
                        if ca and acked.get(r["name"]) != ca:
                            if acked.get(r["name"]) is not None or r["status"] == "compromised":
                                ms = (time.time() - ca) * 1000
                                cat = "enforced" if r["status"] == "compromised" else "restored"
                                log_event(conn, "policy_engine", cat,
                                          f"{r['name']} {r['status'].upper()} -> enforced in {ms:.0f} ms",
                                          device=r["name"], severity="warning" if cat == "enforced" else "info")
                            acked[r["name"]] = ca
            if time.time() - last_harvest > COUNTER_EVERY:
                baseline = harvest(conn, baseline)
                last_harvest = time.time()
        except Exception as e:                       # never die: a dead engine means a dead firewall updater
            print("engine error:", e, file=sys.stderr, flush=True)
            time.sleep(1)
        time.sleep(POLL)


if __name__ == "__main__":
    main()
