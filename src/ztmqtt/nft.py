"""Pure function: (inventory, policies, device statuses) -> nftables ruleset text.
No I/O here, so it is easy to unit-test (tests/test_nft.py)."""
import re


def _cid(s):
    return re.sub(r"[^A-Za-z0-9_]", "_", s)


def _allow(src_ip, dst_ip, a, counter):
    return "ip saddr %s ip daddr %s %s dport %s %s accept" % (src_ip, dst_ip, a["proto"], a["port"], counter)


def build_ruleset(inv, pol, status, mode="zero_trust", benchmark_plain=False):
    devs = inv["devices"]
    ip = lambda n: devs[n]["ip"]
    counters, rules = [], []

    def cnt(name):
        name = _cid(name)
        if name not in counters:
            counters.append(name)
        return f'counter name "{name}"'

    comp = [n for n in devs if status.get(n) == "compromised"]
    normal = [n for n in devs if n not in comp]

    if mode == "flat":
        # Baseline for the "flat vs segmented" experiment: everything may talk to everything.
        chain_policy = "accept"
    else:
        chain_policy = "drop"
        # 1) QUARANTINE first (before the 'established' rule, so existing sessions are cut too)
        for q in comp:
            for a in pol["quarantine"]["allow"]:
                rules.append(_allow(ip(q), ip(a["to"]), a, cnt("qallow_%s__%s" % (q, a["to"]))))
            for d in devs:
                if d != q:
                    rules.append("ip saddr %s ip daddr %s %s drop" % (ip(q), ip(d), cnt("blk_%s__%s" % (q, d))))
            rules.append("ip saddr %s %s drop" % (ip(q), cnt("blk_%s__any" % q)))
            rules.append("ip daddr %s %s drop" % (ip(q), cnt("blk_any__%s" % q)))
        # 2) stateful: replies to already-allowed connections
        rules.append("ct state invalid drop")
        rules.append("ct state established,related accept")
        # 3) role policy = least privilege allow-list
        for s in normal:
            for a in pol["roles"][devs[s]["role"]]["allow"]:
                nm = "allow_%s__%s_%s_%s" % (s, a["to"], a["proto"], a["port"])
                rules.append(_allow(ip(s), ip(a["to"]), a, cnt(nm)))
            if benchmark_plain:
                for b in pol.get("benchmark_plain", {}).get("allow", []):
                    if b["from"] == s:
                        nm = "allow_%s__%s_%s_%s_benchmark" % (s, b["to"], b["proto"], b["port"])
                        rules.append(_allow(ip(s), ip(b["to"]), b, cnt(nm)))
        # 4) explicit per-pair drops (so every blocked attempt shows up on the dashboard with src -> dst)
        for s in normal:
            for d in devs:
                if d != s:
                    rules.append("ip saddr %s ip daddr %s %s drop" % (ip(s), ip(d), cnt("blk_%s__%s" % (s, d))))
        rules.append("%s drop" % cnt("blk_unmatched"))

    out = ["table inet ztfw", "delete table inet ztfw", "table inet ztfw {"]
    for c in counters:
        out.append(f"  counter {c} {{ packets 0 bytes 0 }}")
    out += ["  chain forward {",
            f"    type filter hook forward priority 0; policy {chain_policy};"]
    out += [f"    {r}" for r in rules]
    out += ["  }", "}", ""]
    return "\n".join(out)
