"""Performance measurements, run inside the monitor container (needs the plain listener -> `cli benchmark on`).
  python -m ztmqtt.bench --n 50 [--plain]   ->  one JSON line: connect time + message latency (mean/p95), CPU, memory"""
import argparse, json, os, resource, statistics, threading, time

from .common import mqtt_client, mqtt_target

NAME = os.environ.get("DEVICE_NAME", "monitor")


def p95(xs):
    xs = sorted(xs); return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def one_connect(plain):
    ev = threading.Event(); t0 = time.perf_counter(); r = {}
    c = mqtt_client(f"bench-{time.time_ns()}", os.environ["MQTT_USER"], os.environ["MQTT_PASS"], tls=not plain)
    c.on_connect = lambda *a: (r.setdefault("ms", (time.perf_counter() - t0) * 1000), ev.set())
    c.connect_async(*mqtt_target(tls=not plain)); c.loop_start(); ev.wait(10); c.disconnect(); c.loop_stop()
    return r.get("ms")


def latency(plain, n):
    topic, got, lat = "lab/bench/lat", threading.Event(), []
    c = mqtt_client(f"benchlat-{time.time_ns()}", os.environ["MQTT_USER"], os.environ["MQTT_PASS"], tls=not plain)
    ready = threading.Event()
    c.on_connect = lambda cl, *a: cl.subscribe(topic, qos=1)
    c.on_subscribe = lambda *a: ready.set()
    c.on_message = lambda cl, ud, m: (lat.append((time.perf_counter() - float(m.payload)) * 1000), got.set())
    c.connect_async(*mqtt_target(tls=not plain)); c.loop_start(); ready.wait(10)
    for _ in range(n):
        got.clear(); c.publish(topic, str(time.perf_counter()), qos=1); got.wait(5)
    c.disconnect(); c.loop_stop()
    return lat


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--n", type=int, default=30); ap.add_argument("--plain", action="store_true")
    a = ap.parse_args()
    cpu0 = time.process_time()
    conns = [x for x in (one_connect(a.plain) for _ in range(a.n)) if x is not None]
    lat = latency(a.plain, a.n)
    print(json.dumps({"mode": "plain" if a.plain else "tls", "n": a.n,
                      "connect_ms_mean": round(statistics.mean(conns), 2), "connect_ms_p95": round(p95(conns), 2),
                      "latency_ms_mean": round(statistics.mean(lat), 2), "latency_ms_p95": round(p95(lat), 2),
                      "cpu_seconds": round(time.process_time() - cpu0, 3),
                      "max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}))


if __name__ == "__main__":
    main()
