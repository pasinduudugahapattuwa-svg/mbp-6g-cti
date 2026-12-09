#!/usr/bin/env python3
"""dRAX Databus client sensor (read-only): which Kafka consumer groups use the Databus, and from where.

The dRAX Databus accepts clients without authentication, so any host that can reach it can read RAN state and
configuration messages. This sensor polls the broker's group list (Kafka admin API: ListGroups / DescribeGroups,
read-only) and reports groups that are not in the learned baseline as databus_unknown_client events in the MBP
event format (events_groups.jsonl), with the client id and host as observables.

  learn  python3 drax_groups_sensor.py learn --broker 192.168.122.100:31090 --seconds 300 --profile ~/drax_run/groups_profile.json
  watch  python3 drax_groups_sensor.py watch --broker 192.168.122.100:31090 --profile ~/drax_run/groups_profile.json --out ~/drax_run/live4
Nothing is written to the bus; our own sensors use no consumer group, so they are not listed.

v0.2 (9 Dec 2026, from the live scenario): an unknown group is reported when first seen, and then once per minute only
while it has members. The broker keeps listing a group for some minutes after its client has left (empty group);
v0.1 kept reporting it every minute.
"""
import argparse, json, os, sys, time
from kafka import KafkaAdminClient

VERSION = "mbp-drax-groups-sensor-0.2"
SITE = os.environ.get("SITE", "ucd-drax-1")


def admin(broker):
    return KafkaAdminClient(bootstrap_servers=broker, client_id="mbp-groups-sensor", request_timeout_ms=10000)


def list_groups(a):
    """[(group_id, protocol_type, state)] - kafka-python 3 (list_groups) or 2 (list_consumer_groups)."""
    res = a.list_groups() if hasattr(a, "list_groups") else a.list_consumer_groups()
    out = []
    for g in res:
        if isinstance(g, dict): out.append((g.get("group_id"), g.get("protocol_type", ""), g.get("group_state", "")))
        else: out.append((g[0], g[1] if len(g) > 1 else "", ""))
    return sorted(set(out))


def members(a, gids):
    """{group_id: [(client_id, client_host)]} (best effort)."""
    if not gids: return {}
    try:
        if hasattr(a, "describe_groups"):
            res = a.describe_groups(list(gids))
            return {g: [(m.get("client_id"), str(m.get("client_host", "")).lstrip("/")) for m in d.get("members", [])]
                    for g, d in res.items()}
        res = a.describe_consumer_groups(list(gids))
        return {g.group: [(m.client_id, str(m.client_host).lstrip("/")) for m in g.members] for g in res}
    except Exception as e:
        print(f"describe failed: {e}", file=sys.stderr); return {}


def iso(t): return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t))


def event(gid, info, t, run):
    obs = [{"type": "ipv4-addr", "value": h} for _, h in info if h and h.replace(".", "").isdigit()]
    return {"event_id": f"{run}-databus_unknown_client-{gid}-{int(t)}", "timestamp": iso(t - 10), "end": iso(t),
            "sensor_id": "drax-databus-groups", "site": SITE, "asset": "drax-databus", "zone": "ric",
            "service": "drax-databus", "technique": "databus_unknown_client", "finding_class": "attack", "confidence": 0.85,
            "minutes": 1, "detector": VERSION, "assertion": "automated", "simulation_flag": "testbed", "observables": obs,
            "detail": {"group": gid, "clients": [{"client_id": c, "host": h} for c, h in info]}, "emitted_at": time.time()}


def cmd_learn(x):
    a, seen, t_end = admin(x.broker), set(), time.time() + x.seconds
    while time.time() < t_end:
        seen |= {g for g, _, _ in list_groups(a)}; time.sleep(x.every)
    json.dump({"created": time.time(), "broker": x.broker, "groups": sorted(seen)}, open(x.profile, "w"), indent=1)
    print(f"{len(seen)} consumer group(s) in the baseline -> {x.profile}: {sorted(seen)}")


def cmd_watch(x):
    prof = set(json.load(open(x.profile))["groups"]); os.makedirs(x.out, exist_ok=True)
    run = os.path.basename(os.path.realpath(x.out)); a, done, seen = admin(x.broker), set(), set()
    print(f"watching consumer groups (baseline {sorted(prof)}) -> {x.out}/groups.jsonl, events_groups.jsonl", file=sys.stderr)
    while True:
        t = time.time()
        try: groups = list_groups(a)
        except Exception as e:
            print(f"list failed: {e}", file=sys.stderr); time.sleep(x.every); continue
        new = [g for g, _, _ in groups if g not in prof]
        info = members(a, new); state = {g: s for g, _, s in groups}
        with open(os.path.join(x.out, "groups.jsonl"), "a") as f:
            f.write(json.dumps({"t": t, "groups": [{"group": g, "protocol": p, "state": s} for g, p, s in groups],
                                "unknown": new}) + "\n")
        with open(os.path.join(x.out, "events_groups.jsonl"), "a") as f:
            for g in new:
                active = bool(info.get(g)) or state.get(g) in ("Stable", "PreparingRebalance", "CompletingRebalance")
                first = g not in seen; seen.add(g)
                key = (g, int(t // 60))                          # one event per group and minute ...
                if key in done or not (first or active): continue  # ... and only while it has members
                done.add(key); e = event(g, info.get(g, []), t, run); e["detail"]["state"] = state.get(g, "")
                f.write(json.dumps(e) + "\n")
                print(f"{e['timestamp']} databus_unknown_client {g} {info.get(g, [])}", flush=True)
        time.sleep(x.every)


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("learn"); l.add_argument("--broker", required=True); l.add_argument("--profile", required=True)
    l.add_argument("--seconds", type=float, default=300); l.add_argument("--every", type=float, default=10)
    w = sub.add_parser("watch"); w.add_argument("--broker", required=True); w.add_argument("--profile", required=True)
    w.add_argument("--out", required=True); w.add_argument("--every", type=float, default=5)
    x = ap.parse_args()
    cmd_learn(x) if x.cmd == "learn" else cmd_watch(x)


if __name__ == "__main__":
    main()
