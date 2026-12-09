#!/usr/bin/env python3
"""dRAX asset-state and configuration-change sensor (no UE traffic needed). Reads the dRAX Databus only.
state.jsonl: DUs/cells from cu_state + flags du_down, cell_down, du_new, du_gone.
config.jsonl: counts of raw.messages per (type, DU, path); for updates a keyed content digest. Values never stored."""
import argparse, hashlib, json, os, re, secrets, sys, time, datetime as dt
from collections import Counter
from kafka import KafkaConsumer

CU_STATE, MESSAGES = "accelleran.drax.5g.ric.raw.cu_state", "accelleran.drax.5g.ric.raw.messages"
DU_IN_PATH = re.compile(r"du\[name='([^']+)'\]")


def iso(t): return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def items(d):
    it = (d or {}).get("items", {})
    return list(it.values()) if isinstance(it, dict) else list(it or [])


def parse_du_beacon(v):
    b = v.get("DuBeaconInfo")
    if not b: return None
    out = {}
    for du in items(b.get("DuList")):
        name = str(du.get("DuName") or du.get("TransportLayerAddress") or du.get("GnbDuId"))
        cells = {str(c.get("Pci")): c.get("State") for c in items(du.get("ServedCellList"))}
        out[name] = {"tla": du.get("TransportLayerAddress"), "state": du.get("State"), "cells": cells}
    return out


def digest_key(path=os.path.expanduser("~/.drax_digest_key")):
    if not os.path.exists(path):
        with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f: f.write(secrets.token_hex(32))
    return bytes.fromhex(open(path).read().strip())


KEY = None


def config_key(v):
    kind = next((k for k in v if k not in ("topic", "tlpublishTime__")), None)
    body = v.get(kind) if isinstance(v.get(kind), dict) else {}
    path = str(body.get("RequestedPath", ""))[:200]
    m = DU_IN_PATH.search(path)
    dig = None
    if kind and "Update" in kind and KEY:
        content = json.dumps({k: x for k, x in body.items() if k != "RequestedPath"}, sort_keys=True).encode()
        dig = hashlib.blake2b(content, key=KEY, digest_size=6).hexdigest()
    return kind, (m.group(1) if m else None), path, dig


class State:
    def __init__(self, gone):
        self.gone, self.known, self.last_seen, self.prev = gone, set(), {}, {}

    def update(self, dus, t):
        flags = {"du_new": [], "du_down": [], "cell_down": []}
        first = not self.known
        for name, d in dus.items():
            if not first and name not in self.known: flags["du_new"].append(name)
            p = self.prev.get(name)
            if p and p["state"] == "OPERATIONAL" and d["state"] != "OPERATIONAL": flags["du_down"].append(name)
            for pci, st in d["cells"].items():
                if p and p["cells"].get(pci) == "ACTIVATED" and st != "ACTIVATED": flags["cell_down"].append(f"{name}/pci{pci}")
            self.known.add(name); self.last_seen[name] = t; self.prev[name] = d
        return flags

    def missing(self, t):
        return [n for n in sorted(self.known) if t - self.last_seen.get(n, t) > self.gone]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--broker", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--every", type=float, default=5); ap.add_argument("--gone", type=float, default=30)
    ap.add_argument("--no-config", action="store_true")
    a = ap.parse_args()
    global KEY; KEY = digest_key()
    os.makedirs(a.out, exist_ok=True)
    topics = [CU_STATE] + ([] if a.no_config else [MESSAGES])
    c = KafkaConsumer(*topics, bootstrap_servers=a.broker, group_id=None, auto_offset_reset="latest", consumer_timeout_ms=500)
    st, dus, fresh, t_beacon, cfg, t0 = State(a.gone), {}, None, None, Counter(), time.time()
    print(f"reading {topics} -> {a.out}/state.jsonl, config.jsonl", file=sys.stderr)
    while True:
        for m in c:
            try: v = json.loads(m.value)
            except Exception: continue
            if m.topic == CU_STATE:
                d = parse_du_beacon(v)
                if d is not None: fresh, t_beacon = d, time.time()
            else:
                cfg[config_key(v)] += 1
            if time.time() - t0 >= a.every: break
        t = time.time()
        if t - t0 < a.every: continue
        if fresh is not None: flags, dus = st.update(fresh, t), fresh
        else: flags = {"du_new": [], "du_down": [], "cell_down": []}
        flags["du_gone"] = st.missing(t)
        rec = {"t": t, "t_iso": iso(t), "beacon_age_s": None if t_beacon is None else round(t - t_beacon, 1), "n_du": len(dus),
               "n_du_operational": sum(d["state"] == "OPERATIONAL" for d in dus.values()),
               "n_cells": sum(len(d["cells"]) for d in dus.values()),
               "n_cells_active": sum(s == "ACTIVATED" for d in dus.values() for s in d["cells"].values()),
               **flags, "dus": dus}
        with open(os.path.join(a.out, "state.jsonl"), "a") as f: f.write(json.dumps(rec) + "\n")
        if not a.no_config:
            crec = {"t": t, "t_iso": iso(t), "n_msgs": sum(cfg.values()),
                    "n_update": sum(n for (k, _, _, _), n in cfg.items() if k and "Update" in k),
                    "by_path": [{"type": k, "du": du, "path": p, "n": n} for (k, du, p, _), n in cfg.most_common(10)],
                    "changes": [{"type": k, "du": du, "path": p, "digest": g, "n": n} for (k, du, p, g), n in cfg.items()
                                if k and not k.startswith("Get")]}
            with open(os.path.join(a.out, "config.jsonl"), "a") as f: f.write(json.dumps(crec) + "\n")
        cfg, t0, fresh = Counter(), t, None


if __name__ == "__main__":
    main()
