"""Unit tests (no Docker needed):  pytest -q"""
import os, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
os.environ["ZT_CONFIG_DIR"] = str(ROOT / "config")
sys.path.insert(0, str(ROOT / "src")); sys.path.insert(0, str(ROOT / "scripts"))
from ztmqtt.common import load_inventory, load_policies
from ztmqtt.nft import build_ruleset
import setup as zsetup

inv, pol = load_inventory(), load_policies()


def test_zero_trust_default_deny_and_allow():
    r = build_ruleset(inv, pol, {})
    assert "policy drop" in r
    assert "ip saddr 10.10.3.10 ip daddr 10.10.1.10 tcp dport 8883" in r        # sensor -> broker TLS
    assert "ip saddr 10.10.3.10 ip daddr 10.10.4.10 counter" in r               # sensor -> camera is a drop rule
    assert "dport 1883" not in r                                                # plain MQTT not allowed


def test_flat_mode_accepts_all():
    r = build_ruleset(inv, pol, {}, mode="flat")
    assert "policy accept" in r and "drop" not in r.replace("policy drop", "")


def test_quarantine_rules_come_before_established():
    r = build_ruleset(inv, pol, {"camera_1": "compromised"})
    assert r.index("blk_camera_1__any") < r.index("ct state established")
    assert "ip saddr 10.10.4.10 ip daddr 10.10.6.10 udp dport 5140" in r        # logging path kept
    assert "allow_camera_1__broker" not in r                                    # no normal allow for compromised device


def test_benchmark_switch_adds_plain_mqtt_for_monitor_only():
    r = build_ruleset(inv, pol, {}, benchmark_plain=True)
    assert "ip saddr 10.10.2.10 ip daddr 10.10.1.10 tcp dport 1883" in r
    assert r.count("dport 1883") == 1


def test_acl_is_default_deny_and_least_privilege():
    acl = zsetup.build_acl(pol, inv)
    sensor = acl.split("user sensor_A")[1].split("user ")[0]
    assert "topic write lab/site1/sensor_A/telemetry" in sensor and "read" not in sensor
    assert "actuator_A/command" not in sensor


def test_password_hash_format():
    h = zsetup.mosquitto_hash("x")
    assert h.startswith("$7$101$") and len(h.split("$")) == 5
