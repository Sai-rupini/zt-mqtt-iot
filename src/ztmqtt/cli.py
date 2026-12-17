"""Control CLI (same actions as the dashboard buttons).
  docker compose exec dashboard python -m ztmqtt.cli status|compromise <dev>|restore <dev>|mode <flat|zero_trust>|benchmark <on|off>|events [N]"""
import sys
from .common import db, get_setting, log_event, seed_devices, load_inventory, set_setting, set_status


def main(argv):
    conn = db(); seed_devices(conn, load_inventory())
    cmd = argv[0] if argv else "status"
    if cmd in ("compromise", "restore"):
        set_status(conn, argv[1], "compromised" if cmd == "compromise" else "normal"); print(f"{argv[1]}: {cmd}d")
    elif cmd == "mode":
        set_setting(conn, "policy_mode", argv[1]); log_event(conn, "dashboard", "setting", f"policy_mode={argv[1]}"); print("mode", argv[1])
    elif cmd == "benchmark":
        v = "1" if argv[1] == "on" else "0"; set_setting(conn, "benchmark_plain", v)
        log_event(conn, "dashboard", "setting", f"benchmark_plain={v}"); print("benchmark", argv[1])
    elif cmd == "events":
        for r in conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (int(argv[1]) if len(argv) > 1 else 20,)):
            print(f"{r['ts']:.2f} {r['source']:<13}{r['category']:<14}{r['device'] or '-':<11}{r['message']}")
    else:
        print("mode:", get_setting(conn, "policy_mode"), "| benchmark_plain:", get_setting(conn, "benchmark_plain"))
        for r in conn.execute("SELECT name,role,ip,status,last_seen FROM devices"):
            print(f"{r['name']:<11}{r['role']:<9}{r['ip']:<12}{r['status']:<12}last_seen={r['last_seen']}")


if __name__ == "__main__":
    main(sys.argv[1:])
