#!/usr/bin/env python3
"""RIC xApp sensor: every few seconds lists the xApps running in the python_xapp_runner container (docker top, host
side, nothing installed in the container), hashes each xApp file and compares it with the approved inventory.

  --approve : write the inventory (sha256 of the approved xApps) and exit; done once by tb_up.sh
  default   : write one JSON line per interval to --out with counts used by the testbed detector

Approved = the monitoring xApps used by the lab. Control (RC) xApps are not approved in this lab, so an RC xApp that
starts, or any xApp whose file hash is not in the inventory, is what a rogue xApp looks like (W9 C-1, technique
rogue_xapp_e2). Many monitoring xApp instances at once is what an E2 subscription flood looks like.
"""
import argparse, hashlib, json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import append_jsonl, iso

APPROVED_NAMES = "mbp_kpm_logger_xapp.py,kpm_mon_xapp.py,simple_mon_xapp.py"


def sha256(p):
    try: return hashlib.sha256(open(p, "rb").read()).hexdigest()
    except OSError: return None


def runner_container(ric):
    out = subprocess.run(["docker", "compose", "ps", "-q", "python_xapp_runner"], cwd=ric, capture_output=True, text=True)
    return out.stdout.strip().splitlines()[0] if out.stdout.strip() else None


def xapp_processes(cid, ric):
    out = subprocess.run(["docker", "top", cid, "-eo", "pid,args"], capture_output=True, text=True).stdout.splitlines()
    procs = []
    for line in out[1:]:
        parts = line.split(None, 1)
        if len(parts) < 2 or ".py" not in parts[1] or "python" not in parts[1]: continue
        script = next((tok for tok in parts[1].split() if tok.endswith(".py")), None)
        if not script: continue
        name = os.path.basename(script)
        procs.append({"pid": int(parts[0]), "script": name, "args": parts[1][:300],
                      "sha256": sha256(os.path.join(ric, "xApps", "python", name))})
    return procs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ric", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--approved"); ap.add_argument("--approve", action="store_true")
    ap.add_argument("--approve-names", default=APPROVED_NAMES); ap.add_argument("--every", type=float, default=5)
    a = ap.parse_args()
    if a.approve:
        inv = {n: sha256(os.path.join(a.ric, "xApps", "python", n)) for n in a.approve_names.split(",")}
        json.dump({"created": iso(), "approved": inv}, open(a.out, "w"), indent=1)
        print("approved xApps:", {k: (v or "missing")[:12] for k, v in inv.items()}); return
    approved = set(json.load(open(a.approved))["approved"].values()) - {None}
    seen = set(); cid = None
    while True:
        t = time.time()
        try:
            cid = cid or runner_container(a.ric)
            procs = xapp_processes(cid, a.ric) if cid else []
        except Exception as e:                        # RIC restarting: record the gap, keep going
            procs, cid = [], None; print("ric_sensor:", e, file=sys.stderr)
        pids = {p["pid"] for p in procs}; new = pids - seen; seen |= pids
        for p in procs: p["approved"] = p["sha256"] in approved
        rec = {"t": t, "t_iso": iso(t), "runner_up": cid is not None, "n_xapps": len(procs),
               "n_unapproved": sum(not p["approved"] for p in procs),
               "n_monitoring": sum(("kpm" in p["script"] or "mon" in p["script"] or "--metrics" in p["args"]) for p in procs),
               "n_control": sum(("rc" in p["script"] or "ccc" in p["script"] or "ho" in p["script"]) for p in procs),
               "n_new": len(new), "xapps": procs}
        append_jsonl(a.out, rec)
        time.sleep(max(0.0, a.every - (time.time() - t)))


if __name__ == "__main__":
    main()
