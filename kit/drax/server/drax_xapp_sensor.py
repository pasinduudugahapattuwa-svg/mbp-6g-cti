#!/usr/bin/env python3
"""dRAX xApp inventory sensor -> ric.jsonl in the MBP kit format (same fields as sensors/ric_sensor.py), for the
rogue-xApp / E2-flood detector family. dRAX runs xApps as Kubernetes pods labelled drax/role=xapp, so the inventory
is the list of those pods and the digests of their container images (instead of docker top + file hashes on OSC).

Run where kubectl works against the dRAX cluster (on the dRAX VM, or with its kubeconfig):
  python drax_xapp_sensor.py --approve --out approved_xapps.json          # once, with only the lab's approved xApps up
  python drax_xapp_sensor.py --approved approved_xapps.json --out ~/mbp_tb/data/current/ric.jsonl
"""
import argparse, json, subprocess, sys, time, datetime as dt


def iso(t): return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")[:-4] + "Z"


def xapps(selector, kubectl):
    out = subprocess.run(kubectl.split() + ["get", "pods", "-A", "-l", selector, "-o", "json"],
                         capture_output=True, text=True, timeout=20)
    if out.returncode: raise RuntimeError(out.stderr.strip()[:200])
    res = []
    for p in json.loads(out.stdout)["items"]:
        md, st = p["metadata"], p.get("status", {})
        lab = md.get("labels", {})
        digests = sorted(cs.get("imageID", "").split("@")[-1] for cs in st.get("containerStatuses", []) if cs.get("imageID"))
        res.append({"pod": md["name"], "ns": md["namespace"], "uid": md["uid"], "phase": st.get("phase"),
                    "name": lab.get("drax/xapp-name", md["name"]), "digests": digests})
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True); ap.add_argument("--approved"); ap.add_argument("--approve", action="store_true")
    ap.add_argument("--selector", default="drax/role=xapp"); ap.add_argument("--kubectl", default="kubectl")
    ap.add_argument("--every", type=float, default=5)
    a = ap.parse_args()
    if a.approve:
        inv = {x["name"]: x["digests"] for x in xapps(a.selector, a.kubectl)}
        json.dump({"created": iso(time.time()), "approved": inv}, open(a.out, "w"), indent=1)
        print("approved xApps:", list(inv)); return
    ok = {d for ds in json.load(open(a.approved))["approved"].values() for d in ds}
    seen = set()
    while True:
        t = time.time()
        try: xs, up = [x for x in xapps(a.selector, a.kubectl) if x["phase"] in ("Running", "Pending")], True
        except Exception as e: xs, up = [], False; print("drax_xapp_sensor:", e, file=sys.stderr)
        new = {x["uid"] for x in xs} - seen; seen |= {x["uid"] for x in xs}
        for x in xs: x["approved"] = bool(x["digests"]) and all(d in ok for d in x["digests"])
        n = lambda words: sum(any(w in x["name"].lower() for w in words) for x in xs)
        rec = {"t": t, "t_iso": iso(t), "runner_up": up, "n_xapps": len(xs),
               "n_unapproved": sum(not x["approved"] for x in xs),
               "n_monitoring": n(("kpm", "mon", "kpi")), "n_control": n(("rc", "ho", "handover", "control", "ccc")),
               "n_new": len(new), "xapps": xs}
        with open(a.out, "a") as f: f.write(json.dumps(rec) + "\n")
        time.sleep(max(0.0, a.every - (time.time() - t)))


if __name__ == "__main__":
    main()
