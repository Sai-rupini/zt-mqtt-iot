"""Simulated IoT devices. One image, role chosen by DEVICE_ROLE: sensor | camera | actuator | monitor."""
import json, os, random, threading, time

from .common import Reporter, load_inventory, mqtt_client, mqtt_target

NAME, ROLE = os.environ["DEVICE_NAME"], os.environ["DEVICE_ROLE"]
USER, PASS = os.environ.get("MQTT_USER", NAME), os.environ.get("MQTT_PASS", "")
ROOT = load_inventory()["mqtt"]["topic_root"]
rep = Reporter(NAME)
connected = threading.Event()


def connect(on_message=None, subs=()):
    c = mqtt_client(NAME, USER, PASS, tls=True)

    def on_connect(client, ud, flags, rc, props):
        if rc.is_failure:
            rep.send("connect_fail", f"{NAME}: broker refused connection ({rc})", "warning")
            return
        connected.set()
        rep.send("connect_ok", f"{NAME} connected over TLS")
        for t in subs:
            client.subscribe(t, qos=1)

    def on_disconnect(client, ud, flags, rc, props):
        connected.clear()

    c.on_connect, c.on_disconnect = on_connect, on_disconnect
    if on_message:
        c.on_message = on_message
    host, port = mqtt_target(tls=True)
    c.connect_async(host, port, keepalive=15)
    c.loop_start()
    return c


def sensor():
    c, temp = connect(), 27.0
    while True:
        temp = min(36, max(20, temp + random.uniform(-1.2, 1.3)))
        if connected.is_set():
            c.publish(f"{ROOT}/{NAME}/telemetry", json.dumps({"temp": round(temp, 1), "ts": time.time()}), qos=1)
        time.sleep(2)


def camera():
    c, n = connect(), 0
    while True:
        n += 1
        if connected.is_set():
            c.publish(f"{ROOT}/{NAME}/telemetry",
                      json.dumps({"frame": n, "motion": random.random() < 0.3, "ts": time.time()}), qos=1)
        time.sleep(5)


def actuator():
    state = {"on": False}
    cmd_topic = f"{ROOT}/{NAME}/command"

    def on_message(client, ud, msg):
        payload = msg.payload.decode(errors="replace")
        state["on"] = payload.strip().upper() == "ON"
        rep.send("command_rx", f"{NAME} received command '{payload}' on {msg.topic}")
        client.publish(f"{ROOT}/{NAME}/status", json.dumps({"on": state["on"]}), qos=1, retain=True)

    c = connect(on_message, subs=[cmd_topic])
    while True:
        time.sleep(10)
        if connected.is_set():
            c.publish(f"{ROOT}/{NAME}/status", json.dumps({"on": state["on"]}), qos=1, retain=True)


def monitor():
    last = {"cmd": None}

    def on_message(client, ud, msg):
        payload = msg.payload.decode(errors="replace")
        rep.send("telemetry", topic=msg.topic, payload=payload)
        parts = msg.topic.split("/")
        if parts[-1] == "telemetry" and "temp" in payload:       # tiny automation: fan on when hot
            try:
                want = "ON" if json.loads(payload)["temp"] > 30 else "OFF"
            except (ValueError, KeyError):
                return
            if want != last["cmd"]:
                last["cmd"] = want
                client.publish(f"{ROOT}/actuator_A/command", want, qos=1)

    connect(on_message, subs=[f"{ROOT}/#"])
    while True:
        time.sleep(60)


if __name__ == "__main__":
    rep.start_heartbeat()
    rep.send("startup", f"{NAME} ({ROLE}) starting")
    {"sensor": sensor, "camera": camera, "actuator": actuator, "monitor": monitor}[ROLE]()
