#!/usr/bin/env python3
"""W11 AI->CTI pipeline (unchanged code) fed with testbed detection events, with optional live push to OpenCTI.

Batch (after a run):   run_pipeline_tb.py --runs RUN_DIR [RUN_DIR ...] --out RESULTS_DIR [--push]
Live (during a run):   run_pipeline_tb.py --runs ~/mbp_tb/data/current --out ... --follow --push

Inputs per run: events_tb.jsonl (tb_detector) and events_quantum.jsonl (quantum_live).
Prior intelligence: CTI dataset v1.1 + quantum knowledge, exactly as in the W11 notebook.
Outputs: cti_dataset_tb_bundle.json, incidents.csv, pipeline_tb_results.json, latency.jsonl (live), offline checks.

W15 options (testbed side only; the W11 pipeline code is unchanged):
  --quantum-merge        one incident per quantum attack instead of one per predicted noise class. Consecutive quantum
                         events on the same backend (gap <= --quantum-gap-min) form one episode; the episode technique is
                         the confidence-weighted majority class (batch) or the first window's class (--follow, because a
                         live incident cannot change its key). Each event keeps its own class in window_technique.
  --cooc damped          co-occurrence links only between incidents of different families (different quantum noise
                         classes, or the three AI-service techniques, are alternative readings of one stream, not
                         co-occurring activity) that lie within --corr-window-min of each other. Default: w11 rule.

Live latency (W2 criterion: ingest-to-query p95 < 5 s) is measured per event as
  detected (event written by the detector) -> ingested by the pipeline -> imported into OpenCTI -> readable by query.
"""
import argparse, copy, glob, hashlib, json, os, signal, sys, tempfile, time
import numpy as np, pandas as pd
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from tb_common import use_pipeline, read_jsonl, append_jsonl, iso, PIPELINE_DIR
use_pipeline()
import cti_pipeline as cp, quantum_cti as qc, offline_checks as oc

cp.SIM = "sim:testbed"          # objects created from testbed data are labelled sim:testbed (prior intelligence keeps its labels)
EVENT_FILES = ("events_tb.jsonl", "events_quantum.jsonl")


QFINDING = {"depolarizing_noise": "behaviour", "amplitude_damping": "behaviour", "thermal_relaxation": "behaviour"}


def _q(e): return e.get("zone") == "quantum"


def _retag(e, tech):
    e = dict(e); e.setdefault("window_technique", e["technique"])
    e["technique"] = tech; e["finding_class"] = QFINDING.get(tech, "attack"); return e


def quantum_merge_batch(evs, gap_min):
    """All events known: episode technique = confidence-weighted majority of its windows."""
    out = [e for e in evs if not _q(e)]; Q = sorted((e for e in evs if _q(e)), key=lambda e: (e["asset"], pd.Timestamp(e["timestamp"])))
    gap = pd.Timedelta(minutes=gap_min); ep = []

    def close():
        if not ep: return
        w = {}
        for e in ep: w[e["technique"]] = w.get(e["technique"], 0.0) + float(e["confidence"])
        tech = max(w, key=w.get); out.extend(_retag(e, tech) for e in ep); ep.clear()
    for e in Q:
        if ep and (e["asset"] != ep[-1]["asset"] or pd.Timestamp(e["timestamp"]) - pd.Timestamp(ep[-1]["end"]) > gap): close()
        ep.append(e)
    close()
    return sorted(out, key=lambda e: (pd.Timestamp(e["timestamp"]), e["event_id"]))


class QuantumEpisodes:
    """Live: an episode keeps the class of its first window."""
    def __init__(self, gap_min): self.gap = pd.Timedelta(minutes=gap_min); self.open = {}

    def __call__(self, e):
        if not _q(e): return e
        st = self.open.get(e["asset"]); t0 = pd.Timestamp(e["timestamp"])
        if st is None or t0 - st[1] > self.gap: st = [e["technique"], None]
        st[1] = pd.Timestamp(e["end"]); self.open[e["asset"]] = st
        return _retag(e, st[0])


class TBPipeline(cp.CTIPipeline):
    """W11 pipeline with an optional damped co-occurrence rule (everything else inherited unchanged)."""
    def __init__(self, *args, cooc="w11", **kw):
        super().__init__(*args, **kw); self.cooc = cooc

    def correlate(self):
        if self.cooc == "w11": return super().correlate()
        by_site = {}
        for st in self.inc.values(): by_site.setdefault(st["site"], []).append(st)
        for sts in by_site.values():
            sts.sort(key=lambda s: s["first"])
            for i, a in enumerate(sts):
                for b in sts[i + 1:]:
                    if b["first"] - a["last"] > self.window: break
                    same_target = a["asset"] == b["asset"] or self.asset_id[a["technique"]] == self.asset_id[b["technique"]]
                    if a["family"] != b["family"] and same_target and b["id"] not in a["cooccur"]:
                        a["cooccur"].add(b["id"]); b["cooccur"].add(a["id"])
                        self._rel(a["id"], "related-to", b["id"], "co-occurring activity on the same site", ["cti:rel:co-occurs"],
                                  when=cp._iso(max(a["first"], b["first"])))
                        self.stats["co_occurrence_links"] += 1
        for iid in self.inc: self._write_incident(iid)


def prior():
    base = json.load(open(os.path.join(PIPELINE_DIR, "inputs", "cti_dataset_v1_1_bundle.json")))["objects"]
    author = next(o["id"] for o in base if o["type"] == "identity")
    return base + qc.quantum_knowledge(author)[0]


def benign_values(runs):
    """IPs seen outside attack windows (never promoted to indicators)."""
    vals = set()
    for r in runs:
        wf = os.path.join(r, "windows.csv")
        if os.path.exists(wf):
            W = pd.read_csv(wf).fillna({"observables": ""})
            for s in W[W.label == "normal"].observables: vals |= set(filter(None, str(s).split(";")))
    return vals


def checks(bundle, out):
    """W11 offline checks; the simulation-flag rule accepts sim:testbed as well as sim:synthetic."""
    b = copy.deepcopy(bundle)
    for o in b["objects"]:
        if "sim:testbed" in o.get("labels", []): o["labels"] = o["labels"] + ["sim:synthetic"]
    p = os.path.join(out, "_check_copy.json"); json.dump(b, open(p, "w"))
    res = oc.run(p); os.remove(p); return res


STD_SCO = {"ipv4-addr", "ipv6-addr", "domain-name", "url", "file", "network-traffic", "x509-certificate", "email-addr",
           "mac-addr", "autonomous-system", "user-account", "process", "software", "windows-registry-key", "directory",
           "mutex", "artifact", "email-message"}


def for_opencti(objects):
    """OpenCTI accepts standard STIX 2.1 objects only. Custom observables (x-detection-window, x-quantum-job) are dropped
    by its importer, which leaves an observed-data with no objects (rejected) and every relationship to it unresolved.
    Here: observed-data keep only standard observables; an observed-data left empty is replaced by a Note holding the
    detection-window details, attached to the incident. The local CTI bundle (offline checks) is not changed."""
    byid = {o["id"]: o for o in objects}
    evid = {}                                             # observed-data id -> incident ids that cite it as evidence
    for o in objects:
        if o["type"] == "relationship" and o["target_ref"].startswith("observed-data--"):
            evid.setdefault(o["target_ref"], []).append(o["source_ref"])
    out, dropped = [], set()
    for o in objects:
        t = o["type"]
        if t.startswith("x-") and t not in ("x-opencti-text",):
            continue                                      # custom SCO: not importable
        if t == "observed-data":
            refs = [r for r in o.get("object_refs", []) if r.split("--")[0] in STD_SCO]
            if refs:
                out.append(dict(o, object_refs=refs)); continue
            dropped.add(o["id"])
            win = next((byid[r] for r in o.get("object_refs", []) if r.startswith("x-detection-window--") and r in byid), {})
            incs = [i for i in evid.get(o["id"], []) if i in byid]
            if not incs: continue
            text = (f"Detection window {win.get('event_id', '')}: technique {win.get('technique', '')} on asset "
                    f"{win.get('asset_key', '')} at {win.get('site', '')}, {win.get('start', o.get('first_observed'))} to "
                    f"{win.get('end', o.get('last_observed'))}, confidence {win.get('confidence', '')}, detector "
                    f"{win.get('detector', '')}" + (f", {win['jobs']} QML jobs" if "jobs" in win else "") +
                    (f", lab ground truth {win['lab_ground_truth']}" if win.get("lab_ground_truth") is not None else "") + ".")
            note = {"type": "note", "spec_version": "2.1", "id": cp._sid("note", o["id"], "evidence"),
                    "created": o["created"], "modified": o["modified"], "abstract": "Detection evidence",
                    "content": text, "object_refs": incs, "labels": o.get("labels", [])}
            if o.get("created_by_ref"): note["created_by_ref"] = o["created_by_ref"]
            out.append(note)
            continue
        if t == "relationship" and (o["source_ref"] in dropped or o["target_ref"] in dropped):
            continue                                      # evidence link now carried by the Note's object_refs
        if t == "sighting" and o.get("observed_data_refs"):
            keep = [r for r in o["observed_data_refs"] if r not in dropped]
            o = dict(o); o.pop("observed_data_refs")
            if keep: o["observed_data_refs"] = keep
        out.append(o)
    # second pass: relationships that referenced observed-data dropped later in the list; report lists kept objects only
    out = [o for o in out if not (o["type"] == "relationship" and (o["source_ref"] in dropped or o["target_ref"] in dropped))]
    keep = {o["id"] for o in out}
    return [dict(o, object_refs=[r for r in o["object_refs"] if r in keep]) if o["type"] == "report" else o for o in out]


class OpenCTI:
    def __init__(self, url, token):
        from pycti import OpenCTIApiClient
        self.api = OpenCTIApiClient(url, token, log_level="error"); self.sent = {}; self.conf = {}

    def push(self, objects, skip=("report",), only=None):
        """Import only objects that changed since the last push (update=True keeps ids: updates, never duplicates).
        The report (whose object list grows with every event) is pushed with the final bundle only.
        only: a set of STIX types to push now (the rest is pushed by a later call)."""
        delta = []
        for o in for_opencti(objects):
            if o["type"] in skip or (only and o["type"] not in only): continue
            if o["type"] == "incident" and "confidence" in o:
                # OpenCTI ignores an upsert whose confidence is below the stored one; the pipeline's incident confidence
                # is the mean of its events and can dip, which froze incidents in OpenCTI (W16 rehearsal). Send the
                # highest confidence so far (the strongest evidence seen) so every update is applied.
                o = dict(o); o["confidence"] = self.conf[o["id"]] = max(o["confidence"], self.conf.get(o["id"], 0))
            h = hashlib.sha1(json.dumps(o, sort_keys=True).encode()).hexdigest()
            if self.sent.get(o["id"]) != h: delta.append(o); self.sent[o["id"]] = h
        if delta:
            self.api.stix2.import_bundle_from_json(json.dumps({"type": "bundle", "id": f"bundle--{cp.uuid.uuid4()}",
                                                               "objects": delta}), update=True)
        return len(delta)

    def readable(self, incident_id, modified=None, timeout=30):
        """True once OpenCTI returns the incident - and, for an update, its new version (modified >= the pipeline's)."""
        t = time.time(); want = pd.Timestamp(modified) if modified else None
        while time.time() - t < timeout:
            r = self.api.incident.read(id=incident_id)
            if r:
                got = r.get("modified") or r.get("updated_at")
                if want is None or not got or pd.Timestamp(got) >= want: return True
            time.sleep(0.1)
        return False


def run(a):
    os.makedirs(a.out, exist_ok=True)
    pipe = TBPipeline(prior(), merge_gap_min=a.merge_gap_min, corr_window_min=a.corr_window_min,
                      benign_values=benign_values(a.runs), cooc=a.cooc)
    live_q = QuantumEpisodes(a.quantum_gap_min) if a.quantum_merge else None
    octi = None
    if a.push:
        url, tok = os.environ.get("OPENCTI_URL"), os.environ.get("OPENCTI_TOKEN")
        if not (url and tok): raise SystemExit("source ~/mbp_tb/opencti.env first (OPENCTI_URL, OPENCTI_TOKEN)")
        octi = OpenCTI(url, tok); t = time.time()
        n = octi.push(pipe.bundle()["objects"]); print(f"prior intelligence pushed to OpenCTI: {n} objects in {time.time() - t:.0f} s")
    seen = set(); lat_path = os.path.join(a.out, "latency.jsonl")

    def new_events():
        evs = []
        for r in a.runs:
            for f in EVENT_FILES:
                for e in read_jsonl(os.path.join(r, f)):
                    if e["event_id"] not in seen: evs.append(e)
        evs = sorted(evs, key=lambda e: (pd.Timestamp(e["timestamp"]), e["event_id"]))
        if a.quantum_merge:
            evs = [live_q(e) for e in evs] if a.follow else quantum_merge_batch(evs, a.quantum_gap_min)
        return evs

    def _stop(signum, frame): raise KeyboardInterrupt
    signal.signal(signal.SIGINT, _stop); signal.signal(signal.SIGTERM, _stop)   # Ctrl-C, pkill -INT or kill: clean stop
    try:
        loop(a, pipe, octi, seen, lat_path, new_events)
    except KeyboardInterrupt:
        print("stopping: writing final outputs")
    write_outputs(pipe, a, final=True, octi=octi)


def loop(a, pipe, octi, seen, lat_path, new_events):
    while True:
        evs = new_events()
        for e in evs:
            seen.add(e["event_id"]); t_in = time.time(); action = pipe.ingest(e)
            if a.follow:
                pipe.correlate()
                iid = pipe.log[-1]["incident"] if pipe.log and pipe.log[-1]["event_id"] == e["event_id"] else None
                rec = {"event_id": e["event_id"], "technique": e["technique"], "action": action, "incident": iid,
                       "detected_at": e.get("emitted_at"), "ingested_at": t_in, "pipeline_ms": round(pipe.latency_ms[-1], 2)}
                if octi and iid:
                    # 1) the incident itself (what an analyst queries), 2) then its evidence, links and sightings
                    objs = pipe.bundle()["objects"]; t_p = time.time()
                    octi.push(objs, only={"incident"}); rec["incident_import_s"] = round(time.time() - t_p, 3)
                    rec["readable"] = octi.readable(iid, pipe.store[iid].get("modified")); rec["queryable_at"] = time.time()
                    t_r = time.time(); rec["objects_pushed"] = octi.push(objs) + 1
                    rec["context_import_s"] = round(time.time() - t_r, 3); rec["pushed_at"] = time.time()
                    rec["prep_s"] = round(t_p - t_in, 3)
                    if e.get("emitted_at"):
                        rec["detect_to_ingest_s"] = round(t_in - e["emitted_at"], 3)
                        rec["detect_to_query_s"] = round(rec["queryable_at"] - e["emitted_at"], 3)
                        rec["detect_to_full_context_s"] = round(rec["pushed_at"] - e["emitted_at"], 3)
                append_jsonl(lat_path, rec)
                print(f"[{iso()}] {action:8s} {e['technique']:22s} {iid or ''}  " +
                      (f"detect->query {rec.get('detect_to_query_s', '-')} s (wait {rec.get('detect_to_ingest_s', '-')}, "
                       f"prep {rec.get('prep_s', '-')}, incident import {rec.get('incident_import_s', '-')}; "
                       f"full context {rec.get('detect_to_full_context_s', '-')} s)" if octi else f"{rec['pipeline_ms']} ms"), flush=True)
        if not a.follow: break
        if evs: write_outputs(pipe, a, final=False)
        time.sleep(0.5)


def write_outputs(pipe, a, final, octi=None):
    pipe.correlate(); pipe.update_indicators(when=iso())
    b = pipe.bundle("MBP CTI dataset (srsRAN testbed run)"); json.dump(b, open(os.path.join(a.out, "cti_dataset_tb_bundle.json"), "w"), indent=1)
    inc = pipe.incidents_table() if pipe.inc else pd.DataFrame()
    inc.to_csv(os.path.join(a.out, "incidents.csv"), index=False)
    if not final: return
    if octi: print("final push:", octi.push(b["objects"], skip=()), "objects")
    chk = checks(b, a.out); lat = np.array(pipe.latency_ms) if pipe.latency_ms else np.array([0.0])
    res = {"runs": [os.path.basename(os.path.realpath(r)) for r in a.runs], "pipeline": cp.VERSION,
           "merge_gap_min": a.merge_gap_min, "corr_window_min": a.corr_window_min, "cooc": a.cooc,
           "quantum_merge": a.quantum_merge, "quantum_gap_min": a.quantum_gap_min if a.quantum_merge else None,
           "stats": {k: int(v) for k, v in pipe.stats.items()}, "incidents": int(len(inc)),
           "co_occurrence_links_unique": sum(1 for o in b["objects"] if o["type"] == "relationship" and "cti:rel:co-occurs" in o.get("labels", [])),
           "incidents_by_technique": inc.groupby("technique").size().to_dict() if len(inc) else {},
           "pipeline_latency_ms": {"median": float(np.median(lat)), "p95": float(np.percentile(lat, 95)), "max": float(lat.max())},
           "offline_checks": f"{chk['summary']['checks_passed']}/{chk['summary']['checks_total']}",
           "failed_checks": [k for k, v in chk["checks"].items() if not v["pass"]]}
    lp = os.path.join(a.out, "latency.jsonl")
    if os.path.exists(lp):
        L = pd.DataFrame(read_jsonl(lp))
        for col in ("detect_to_query_s", "detect_to_full_context_s", "detect_to_ingest_s", "prep_s", "incident_import_s", "context_import_s"):
            if col in L:
                d = L[col].dropna()
                if len(d): res[col] = {"n": int(len(d)), "median": float(d.median()), "p95": float(d.quantile(0.95)), "max": float(d.max())}
        if "detect_to_query_s" in res: res["w2_target_p95_lt_5s"] = bool(res["detect_to_query_s"]["p95"] < 5)
    json.dump(res, open(os.path.join(a.out, "pipeline_tb_results.json"), "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="+", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--follow", action="store_true"); ap.add_argument("--push", action="store_true")
    ap.add_argument("--merge-gap-min", type=float, default=cp.MERGE_GAP_MIN)
    ap.add_argument("--corr-window-min", type=float, default=cp.CORR_WINDOW_MIN)
    ap.add_argument("--cooc", choices=["w11", "damped"], default="w11")
    ap.add_argument("--quantum-merge", action="store_true"); ap.add_argument("--quantum-gap-min", type=float, default=2.0)
    run(ap.parse_args())
