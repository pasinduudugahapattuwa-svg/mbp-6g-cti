#!/usr/bin/env python3
"""Rule detector for the dRAX state sensor: turns state.jsonl / config.jsonl into detection events in the MBP
pipeline format (events_drax.jsonl), one event per finding window.

  learn   build the normal profile from baseline folders (which config messages and paths occur, how often, and
          whether each path's content stays the same)
  detect  apply it to a run folder; --follow for live operation

  python3 drax_state_detector.py learn  --runs ~/drax_run/baseline_20261206 --profile ~/drax_run/drax_profile.json
  python3 drax_state_detector.py detect --run ~/drax_run/live --profile ~/drax_run/drax_profile.json --follow

Findings (technique -> finding class):
  ran_node_outage     DU no longer OPERATIONAL, cell no longer ACTIVATED, or a known DU missing     (behaviour)
  rogue_ran_node      a DU that is not in the profile appears in the CU's DU list                     (attack)
  oran_config_change  a configuration message type / DU / path not in the profile, or new content on
                      a path whose content was stable in the profile                                    (attack)
  oran_config_burst   updates on a path at > --burst x the profile's maximum per window                 (behaviour)
  ran_mgmt_loss       no cell-wrapper beacons, or no CU state, for --silent seconds                     (behaviour)
"""
import argparse, json, os, sys, time
from collections import defaultdict

VERSION = "mbp-drax-state-detector-0.1"
SITE = os.environ.get("SITE", "ucd-drax-1")
FINDING = {"ran_node_outage": "behaviour", "rogue_ran_node": "attack", "oran_config_change": "attack",
           "oran_config_burst": "behaviour", "ran_mgmt_loss": "behaviour"}
CONF = {"ran_node_outage": 0.95, "rogue_ran_node": 0.9, "oran_config_change": 0.8, "oran_config_burst": 0.6,
        "ran_mgmt_loss": 0.7}
BEACONS = ("CwBeaconInfo", "CwRanBeaconInfo")


def read_jsonl(path, start=0):
    """Complete lines from byte offset `start`; returns (records, new offset)."""
    if not os.path.exists(path): return [], start
    with open(path, "rb") as f:
        f.seek(start); data = f.read()
    end = data.rfind(b"\n") + 1
    out = []
    for line in data[:end].splitlines():
        try: out.append(json.loads(line))
        except ValueError: pass
    return out, start + end


def ckey(e): return f'{e["type"]}|{e.get("du")}|{e.get("path", "")}'


def learn(a):
    seen_du, keys, maxn, digests, windows = set(), set(), defaultdict(int), defaultdict(set), 0
    for run in a.runs:
        st, _ = read_jsonl(os.path.join(run, "state.jsonl")); cf, _ = read_jsonl(os.path.join(run, "config.jsonl"))
        for r in st: seen_du |= set(r.get("dus", {}))
        for r in cf:
            windows += 1
            for e in r.get("changes", []):
                k = ckey(e); keys.add(k); maxn[k] = max(maxn[k], e["n"])
                if e.get("digest"): digests[k].add(e["digest"])
    prof = {"created": time.time(), "runs": a.runs, "windows": windows, "dus": sorted(seen_du),
            "keys": {k: {"max_n": maxn[k], "digests": sorted(digests[k]),
                         "stable": 0 < len(digests[k]) <= a.max_digests} for k in sorted(keys)}}
    json.dump(prof, open(a.profile, "w"), indent=1)
    stable = sum(v["stable"] for v in prof["keys"].values())
    print(f"profile: {windows} windows, DUs {prof['dus']}, {len(keys)} message keys ({stable} with stable content) "
          f"-> {a.profile}")


def asset_of(du, cell=None):
    if du: return f"du-{du}"
    if cell: return cell if str(cell).startswith("cell-") else f"cell-{cell}"
    return "drax-ric-1"


def event(tech, t0, t1, asset, run, detail):
    return {"event_id": f"{run}-{tech}-{asset}-{int(t0)}", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t0)),
            "end": time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t1)), "sensor_id": "drax-databus-sensor",
            "site": SITE, "asset": asset, "zone": "ran", "service": "o-ran-du" if asset.startswith(("du-", "cell-")) else "near-rt-ric",
            "technique": tech, "finding_class": FINDING[tech], "confidence": CONF[tech],
            "minutes": max(1, int(round((t1 - t0) / 60))), "detector": VERSION, "assertion": "automated",
            "simulation_flag": "testbed", "observables": [], "detail": detail, "emitted_at": time.time()}


def check_state(r, prof, run):
    t, ev = r["t"], []
    for du in r.get("du_down", []): ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "du_down"}))
    for c in r.get("cell_down", []):
        du, _, pci = c.partition("/pci")
        ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "cell_down", "pci": pci}))
    for du in r.get("du_gone", []): ev.append(event("ran_node_outage", t - 5, t, asset_of(du), run, {"what": "du_gone"}))
    for du in r.get("dus", {}):
        if prof["dus"] and du not in prof["dus"]:
            ev.append(event("rogue_ran_node", t - 5, t, asset_of(du), run,
                            {"what": "du_not_in_profile", "tla": r["dus"][du].get("tla")}))
    return ev


def check_config(r, prof, run, burst):
    t, ev = r["t"], []
    for e in r.get("changes", []):
        k = ckey(e); p = prof["keys"].get(k); asset = asset_of(None, e.get("du"))
        if p is None:
            ev.append(event("oran_config_change", t - 5, t, asset, run,
                            {"what": "new_message_key", "type": e["type"], "path": e.get("path"), "n": e["n"]}))
        else:
            if p["stable"] and e.get("digest") and e["digest"] not in p["digests"]:
                ev.append(event("oran_config_change", t - 5, t, asset, run,
                                {"what": "content_changed", "path": e.get("path"), "digest": e["digest"]}))
            if e["n"] > burst * max(1, p["max_n"]):
                ev.append(event("oran_config_burst", t - 5, t, asset, run,
                                {"what": "rate", "path": e.get("path"), "n": e["n"], "profile_max": p["max_n"]}))
    return ev


def detect(a):
    prof = json.load(open(a.profile)); run = os.path.basename(os.path.realpath(a.run))
    out = os.path.join(a.run, "events_drax.jsonl"); done = set()
    if not a.follow and os.path.exists(out): os.remove(out)
    off = {"state": 0, "config": 0}; last = {"state": time.time(), "beacon": time.time()}
    while True:
        st, off["state"] = read_jsonl(os.path.join(a.run, "state.jsonl"), off["state"])
        cf, off["config"] = read_jsonl(os.path.join(a.run, "config.jsonl"), off["config"])
        ev = []
        for r in st:
            ev += check_state(r, prof, run)
            if r.get("beacon_age_s") is not None and r["beacon_age_s"] < a.silent: last["state"] = r["t"]
        for r in cf:
            ev += check_config(r, prof, run, a.burst)
            if any(e["type"] in BEACONS for e in r.get("changes", [])): last["beacon"] = r["t"]
        now = time.time() if a.follow else max([r["t"] for r in st + cf] or [time.time()])
        for what, tl in last.items():
            if now - tl > a.silent:
                ev.append(event("ran_mgmt_loss", tl, now, "drax-ric-1", run, {"what": f"no_{what}_for_s", "s": round(now - tl)}))
        with open(out, "a") as f:
            for e in ev:
                key = (e["technique"], e["asset"], e["detail"].get("what"), e["detail"].get("path"), e["timestamp"][:16])
                if key in done: continue                 # one event per finding and minute
                done.add(key); f.write(json.dumps(e) + "\n")
                print(f'{e["timestamp"]} {e["technique"]:20s} {e["asset"]:14s} {e["detail"]}', flush=True)
        if not a.follow: return
        time.sleep(a.poll)


def main():
    ap = argparse.ArgumentParser(); sub = ap.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("learn"); l.add_argument("--runs", nargs="+", required=True); l.add_argument("--profile", required=True)
    l.add_argument("--max-digests", type=int, default=3, help="paths with at most this many distinct contents are 'stable'")
    d = sub.add_parser("detect"); d.add_argument("--run", required=True); d.add_argument("--profile", required=True)
    d.add_argument("--follow", action="store_true"); d.add_argument("--poll", type=float, default=2)
    d.add_argument("--burst", type=float, default=3); d.add_argument("--silent", type=float, default=30)
    a = ap.parse_args()
    learn(a) if a.cmd == "learn" else detect(a)


if __name__ == "__main__":
    main()
