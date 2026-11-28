"""End-to-end AI -> CTI pipeline v1 (Week 11).

Detection events from the AI detectors (common W9 event schema) are turned into CTI:
  * create or update incidents: the same technique on the same asset within MERGE_GAP minutes updates the open
    incident (same STIX id, new version) instead of creating a duplicate;
  * attach evidence (observed data per event) and link each incident to the affected asset and the technique;
  * correlate with prior intelligence: indicator matches (sightings, indicator updates), posture findings on the
    affected asset, repeats of earlier incidents, and co-occurring incidents on the same cell or O-RAN asset;
  * score severity with stated reasons;
  * never create an indicator automatically: indicators are promoted only through promote(), which requires an
    analyst name and rationale and writes an analytic note (W9 DR-D6).
The result is a STIX 2.1 bundle (CTI dataset v1.3) that can be imported into OpenCTI with push_to_opencti().
"""
import json, re, time, uuid
from collections import Counter, defaultdict
import numpy as np, pandas as pd
import stix2

VERSION = "mbp-ai-cti-pipeline-1.0"
PROJECT, SIM = "mbp:pipeline-testdata", "sim:synthetic"
NS = uuid.UUID("3b0c1f52-6a1e-4c8e-9a52-6f0d3c1b7e21")      # namespace for stable (deterministic) ids
MERGE_GAP_MIN, CORR_WINDOW_MIN = 30, 60

# technique -> (attack pattern name in the CTI dataset, affected W7 asset name, family)
TECHNIQUES = {
    "rogue_xapp_e2":        ("Malicious or compromised xApp abuses E2 control", "Near-RT RIC (lab site A)", "classical"),
    "evasion":              ("Adversarial evasion of RAN anomaly detector", "AI model: anomaly detector in traffic-steering xApp", "ai"),
    "model_extraction":     ("Model extraction or abuse through RIC APIs", "AI model: anomaly detector in traffic-steering xApp", "ai"),
    "model_abuse":          ("Model abuse or misuse in xApp control loops", "Near-RT RIC (lab site A)", "ai"),
    "ml_dos":               ("Denial of ML service", "AI model: anomaly detector in traffic-steering xApp", "ai"),
    "pqc_abnormal":         ("Abnormal PQC or hybrid handshake events", "O1 termination on O-DU 1", "pqc"),
    "bulk_capture":         ("Bulk capture of encrypted O-RAN traffic (possible HNDL exposure)", "O-Cloud (lab site A)", "pqc"),
    "swap_injection":       ("SWAP gate injection (Q-7.1)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "gate_insertion":       ("Malicious gate insertion (Q-7.2)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "depolarizing_noise":   ("Depolarizing noise injection (Q-7.3)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "amplitude_damping":    ("Amplitude damping injection (Q-7.4)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "measurement_tampering":("Measurement tampering (Q-7.5)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "pulse_level_attack":   ("Pulse-level attack (Q-7.6)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
    "thermal_relaxation":   ("Thermal relaxation injection (Q-7.7)", "Quantum execution backend (QML jobs: QNN, QSVM, VQC)", "quantum"),
}
REQUIRED = ["event_id", "timestamp", "end", "asset", "site", "technique", "finding_class", "confidence", "detector",
            "simulation_flag"]


def _ts(x): return pd.Timestamp(x).tz_convert("UTC") if pd.Timestamp(x).tzinfo else pd.Timestamp(x).tz_localize("UTC")
def _iso(t): return t.strftime("%Y-%m-%dT%H:%M:%S.000Z")
def _d(o): return json.loads(o.serialize())
def _sid(kind, *parts): return f"{kind}--{uuid.uuid5(NS, '|'.join(map(str, parts)))}"


def _ioc_values(pattern):
    return re.findall(r"(?:ipv4-addr:value|domain-name:value|src_ref\.value)\s*=\s*'([^']+)'", pattern)


class CTIPipeline:
    def __init__(self, base_objects, merge_gap_min=MERGE_GAP_MIN, corr_window_min=CORR_WINDOW_MIN, benign_values=()):
        self.store = {o["id"]: o for o in base_objects}          # latest version of every object
        self.order = [o["id"] for o in base_objects]
        self.author = next(o["id"] for o in base_objects if o["type"] == "identity")
        self.gap = pd.Timedelta(minutes=merge_gap_min); self.window = pd.Timedelta(minutes=corr_window_min)
        self.benign = set(benign_values)                         # values seen in normal traffic: never promoted
        byname = defaultdict(list)
        for o in base_objects:
            if o.get("name"): byname[(o["type"], o["name"])].append(o["id"])
        self.pattern_id = {t: byname[("attack-pattern", v[0])][0] for t, v in TECHNIQUES.items() if byname[("attack-pattern", v[0])]}
        self.asset_id = {t: byname[("infrastructure", v[1])][0] for t, v in TECHNIQUES.items() if byname[("infrastructure", v[1])]}
        self.intel = {}                                          # IOC value -> indicator id (prior intelligence)
        for o in base_objects:
            if o["type"] == "indicator":
                for v in _ioc_values(o["pattern"]): self.intel[v] = o["id"]
        self.posture = defaultdict(list)                         # asset id -> posture observed-data ids
        ods = {o["id"] for o in base_objects if o["type"] == "observed-data" and "finding:posture" in o.get("labels", [])}
        for o in base_objects:
            if o["type"] == "relationship" and o["source_ref"] in ods:
                self.posture[o["target_ref"]].append(o["source_ref"])
        self.sensor = stix2.Identity(id=_sid("identity", "mbp-pipeline-sensor"), name="MBP lab detection pipeline",
                                     identity_class="system", created="2026-11-23T00:00:00.000Z", modified="2026-11-23T00:00:00.000Z")
        self.ext = stix2.ExtensionDefinition(id=_sid("extension-definition", "x-mbp-detection"), created_by_ref=self.author,
                                             name="x-mbp-detection", version="0.1.0", created="2026-11-23T00:00:00.000Z",
                                             modified="2026-11-23T00:00:00.000Z",
                                             schema="MBP AI->CTI pipeline: detection state of an incident",
                                             extension_types=["property-extension"])
        for o in (self.sensor, self.ext): self._put(_d(o))
        self.inc = {}                                            # incident id -> state
        self.open_by_key = {}                                    # (technique, asset key) -> incident id
        self.history = defaultdict(list)                         # (technique, asset key) -> incident ids in order
        self.sightings = {}                                      # (indicator id, incident id) -> sighting state
        self.seen_events = set()
        self.stats = Counter(); self.latency_ms = []; self.log = []

    # ---------------------------------------------------------------- store helpers
    def _put(self, o):
        if o["id"] not in self.store: self.order.append(o["id"])
        self.store[o["id"]] = o

    def _rel(self, src, rtype, tgt, desc, labels=(), when=None):
        rid = _sid("relationship", src, rtype, tgt, desc)
        if rid in self.store: return rid
        kw = dict(created=when, modified=when) if when else {}
        self._put(_d(stix2.Relationship(id=rid, source_ref=src, relationship_type=rtype, target_ref=tgt, description=desc,
                                        created_by_ref=self.author, labels=[*labels, PROJECT, SIM], **kw)))
        return rid

    # ---------------------------------------------------------------- ingestion
    def validate(self, ev):
        missing = [k for k in REQUIRED if k not in ev]
        if missing: raise ValueError(f"event {ev.get('event_id')}: missing {missing}")
        if ev["technique"] not in TECHNIQUES: raise ValueError(f"unknown technique {ev['technique']}")
        if ev["finding_class"] == "posture": raise ValueError("posture findings are not detection events (W9 DR-D4)")

    def ingest(self, ev):
        t0 = time.perf_counter(); self.validate(ev)
        if ev["event_id"] in self.seen_events:                   # replayed event: nothing changes
            self.stats["duplicate_events_ignored"] += 1; self.latency_ms.append(1000 * (time.perf_counter() - t0))
            return "ignored"
        self.seen_events.add(ev["event_id"])
        start, end = _ts(ev["timestamp"]), _ts(ev["end"]); key = (ev["technique"], ev["asset"])
        iid = self.open_by_key.get(key)
        if iid and start - self.inc[iid]["last"] <= self.gap:
            action = "updated"; st = self.inc[iid]
            st["last"] = max(st["last"], end); st["events"].append(ev); st["updates"] += 1
        else:
            action = "created"; prev = self.history[key][-1] if self.history[key] else None
            iid = _sid("incident", ev["technique"], ev["asset"], _iso(start))
            st = self.inc[iid] = {"id": iid, "key": key, "technique": ev["technique"], "asset": ev["asset"], "site": ev["site"],
                                  "finding": ev["finding_class"], "first": start, "last": end, "events": [ev], "updates": 0,
                                  "detector": ev["detector"], "prev": prev, "evidence": [], "matched": set(),
                                  "cooccur": set(), "family": TECHNIQUES[ev["technique"]][2]}
            self.open_by_key[key] = iid; self.history[key].append(iid)
            self._rel(iid, "related-to", self.asset_id[ev["technique"]], "affected asset", when=_iso(start))
            self._rel(iid, "related-to", self.pattern_id[ev["technique"]], "suspected technique", when=_iso(start))
            if prev: self._rel(iid, "related-to", prev, "repeat of earlier incident", ["cti:rel:repeat"], when=_iso(start))
        od = self._evidence(ev, start, end); st["evidence"].append(od)
        self._rel(iid, "related-to", od, "evidence", when=_iso(end))
        for v in ev.get("observables", []):                     # correlation with prior intelligence
            ind = self.intel.get(v["value"])
            if ind: self._sight(ind, iid, od, start, end); st["matched"].add(ind)
        self._write_incident(iid)
        self.stats[f"incidents_{action}"] += 1; self.stats["events"] += 1
        self.latency_ms.append(1000 * (time.perf_counter() - t0))
        self.log.append({"event_id": ev["event_id"], "action": action, "incident": iid, "technique": ev["technique"],
                         "ground_truth": ev.get("ground_truth")})
        return action

    def _evidence(self, ev, start, end):
        win = {"type": "x-detection-window", "spec_version": "2.1", "id": _sid("x-detection-window", ev["event_id"]),
               "event_id": ev["event_id"], "asset_key": ev["asset"], "site": ev["site"], "start": _iso(start), "end": _iso(end),
               "technique": ev["technique"], "confidence": round(float(ev["confidence"]), 3), "detector": ev["detector"],
               "lab_ground_truth": ev.get("ground_truth")}
        for k in ("minutes", "jobs"):
            if k in ev: win[k] = int(ev[k])
        self._put(win); refs = [win["id"]]
        for v in ev.get("observables", []):
            sco = stix2.IPv4Address(value=v["value"]) if v["type"] == "ipv4-addr" else stix2.DomainName(value=v["value"])
            self._put(_d(sco)); refs.append(sco.id)
        od = stix2.ObservedData(id=_sid("observed-data", ev["event_id"]), created=_iso(end), modified=_iso(end),
                                first_observed=_iso(start), last_observed=_iso(end), number_observed=1, object_refs=refs,
                                created_by_ref=self.sensor.id, allow_custom=True,
                                labels=["assertion:observed", f"source:telemetry:{ev.get('sensor_id', 'lab-sensor')}", PROJECT, SIM])
        self._put(_d(od)); return od.id

    def _sight(self, ind, iid, od, start, end):
        k = (ind, iid); s = self.sightings.get(k)
        if s is None:
            s = self.sightings[k] = {"id": _sid("sighting", ind, iid), "first": start, "last": end, "count": 0, "ods": [],
                                     "created": start}
            self.stats["sightings_created"] += 1
        else:
            self.stats["sightings_updated"] += 1
        s["count"] += 1; s["last"] = max(s["last"], end); s["ods"].append(od)
        self._put(_d(stix2.Sighting(id=s["id"], created=_iso(s["created"]), modified=_iso(max(s["last"], s["created"] + pd.Timedelta(milliseconds=1))),
                                    sighting_of_ref=ind, first_seen=_iso(s["first"]), last_seen=_iso(s["last"]), count=s["count"],
                                    observed_data_refs=s["ods"], where_sighted_refs=[self.sensor.id], created_by_ref=self.author,
                                    labels=[PROJECT, SIM])))
        self._rel(iid, "related-to", ind, "matches prior intelligence", ["cti:rel:matches-intel"], when=_iso(start))

    # ---------------------------------------------------------------- correlation and severity
    def correlate(self):
        """Link incidents with different techniques on the same site within the correlation window, when they share
        the cell/asset key or target the same O-RAN asset (e.g. rogue xApp and model abuse both on the Near-RT RIC)."""
        by_site = defaultdict(list)
        for st in self.inc.values(): by_site[st["site"]].append(st)
        for site, sts in by_site.items():
            sts.sort(key=lambda s: s["first"])
            for i, a in enumerate(sts):
                for b in sts[i + 1:]:
                    if b["first"] - a["last"] > self.window: break
                    same_target = (a["asset"] == b["asset"] or
                                   self.asset_id[a["technique"]] == self.asset_id[b["technique"]])
                    if a["technique"] != b["technique"] and same_target:
                        a["cooccur"].add(b["id"]); b["cooccur"].add(a["id"])
                        self._rel(a["id"], "related-to", b["id"], "co-occurring activity on the same site", ["cti:rel:co-occurs"],
                                  when=_iso(max(a["first"], b["first"])))
                        self.stats["co_occurrence_links"] += 1
        for iid in self.inc: self._write_incident(iid)

    def _severity(self, st, conf):
        s, why = (2, ["attack"]) if st["finding"] == "attack" else (1, ["behaviour, not a confirmed attack"])
        if conf >= 0.8: s += 1; why.append("detector confidence 0.8 or higher")
        if st["matched"]: s += 1; why.append(f"matches {len(st['matched'])} known indicator(s)")
        if self.posture.get(self.asset_id[st["technique"]]): s += 1; why.append("posture weakness on affected asset")
        if st["prev"]: s += 1; why.append("repeat of an earlier incident")
        if st["cooccur"]: s += 1; why.append(f"co-occurs with {len(st['cooccur'])} other incident(s) on the site")
        return min(s, 5), why

    def _write_incident(self, iid):
        st = self.inc[iid]; evs = st["events"]
        conf = float(np.mean([e["confidence"] for e in evs])); sev, why = self._severity(st, conf)
        gt = [e.get("ground_truth") for e in evs if e.get("ground_truth") is not None]
        name, _, fam = TECHNIQUES[st["technique"]]
        created = st["first"]; modified = max(st["last"], created + pd.Timedelta(milliseconds=1))
        inc = stix2.Incident(
            id=iid, created=_iso(created), modified=_iso(modified),
            name=f"Suspected: {name} at {st['site']} / {st['asset']}",
            description=(f"Automated detection by {st['detector']} via {VERSION}; hypothesis until an analyst confirms it. "
                         f"{len(evs)} detection event(s) from {_iso(st['first'])} to {_iso(st['last'])}. Severity {sev}: "
                         + "; ".join(why) + "."),
            confidence=int(round(100 * conf)), created_by_ref=self.author,
            labels=["assertion:automated", f"source:detector:{st['detector']}", f"finding:{st['finding']}",
                    f"cti:severity:{sev}", f"cti:family:{fam}", PROJECT, SIM],
            extensions={self.ext.id: {"extension_type": "property-extension", "technique": st["technique"],
                                      "asset_key": st["asset"], "site": st["site"], "first_seen": _iso(st["first"]),
                                      "last_seen": _iso(st["last"]), "event_count": len(evs), "update_count": st["updates"],
                                      "max_confidence": round(max(e["confidence"] for e in evs), 3), "severity": sev,
                                      "severity_reasons": why, "matched_indicators": len(st["matched"]),
                                      "lab_ground_truth_share": round(float(np.mean(gt)), 3) if gt else None,
                                      "pipeline": VERSION}}, allow_custom=True)
        self._put(_d(inc)); st["severity"] = sev

    # ---------------------------------------------------------------- analyst-gated indicator promotion
    def promotion_candidates(self, iid):
        """Observables in an incident that are not known intelligence and were never seen in normal traffic."""
        st = self.inc[iid]; out = {}
        for e in st["events"]:
            for v in e.get("observables", []):
                if v["value"] not in self.intel and v["value"] not in self.benign: out[v["value"]] = v["type"]
        return out

    def promote(self, iid, analyst, rationale, when="2026-11-27T10:00:00Z"):
        """Create indicators for an incident's candidate observables; requires an analyst name and rationale."""
        if not analyst or not rationale: raise ValueError("promotion needs an analyst name and a rationale (W9 DR-D6)")
        made = []
        for value, typ in self.promotion_candidates(iid).items():
            pattern = f"[ipv4-addr:value = '{value}']" if typ == "ipv4-addr" else f"[domain-name:value = '{value}']"
            ind = stix2.Indicator(id=_sid("indicator", value), created=when, modified=when, valid_from=when,
                                  name=f"Promoted from {self.inc[iid]['technique']} incident: {value}", pattern=pattern,
                                  pattern_type="stix", confidence=60, created_by_ref=self.author,
                                  labels=["assertion:analytic", "cti:promoted", PROJECT, SIM])
            self._put(_d(ind)); self.intel[value] = ind.id; made.append(ind.id)
            self._rel(ind.id, "indicates", self.pattern_id[self.inc[iid]["technique"]], "promoted by analyst", when=when)
            self._rel(iid, "related-to", ind.id, "source of promoted indicator", ["cti:rel:promoted"], when=when)
        if made:
            self._put(_d(stix2.Note(id=_sid("note", iid, "promotion", analyst), created=when, modified=when,
                                    content=f"Analyst {analyst} confirmed the incident and promoted {len(made)} indicator(s): {rationale}",
                                    object_refs=[iid, *made], created_by_ref=self.author,
                                    labels=["assertion:analytic", PROJECT, SIM])))
        self.stats["indicators_promoted"] += len(made)
        return made

    # ---------------------------------------------------------------- outputs
    def update_indicators(self, when="2026-11-27T00:00:00.000Z"):
        """New version of every prior indicator that was sighted: sighting count in the description, label cti:sighted."""
        counts = Counter()
        for (ind, _), s in self.sightings.items(): counts[ind] += s["count"]
        for ind, n in counts.items():
            o = dict(self.store[ind]); o["modified"] = when
            o["labels"] = sorted(set(o.get("labels", [])) | {"cti:sighted"})
            base = o.get("description", "").split(" [MBP pipeline:")[0]
            o["description"] = (base + f" [MBP pipeline: sighted {n} time(s) in {sum(1 for k in self.sightings if k[0] == ind)} incident(s)]").strip()
            self._put(o)
        self.stats["indicators_updated"] = len(counts)

    def bundle(self, report_name="MBP CTI test dataset v1.3 (AI->CTI pipeline v1)"):
        objs = [self.store[i] for i in self.order]
        for o in objs:
            if o["type"] == "report":
                o["name"] = report_name
                o["object_refs"] = [x["id"] for x in objs if x["type"] not in ("extension-definition", "report")]
        return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}

    def incidents_table(self):
        rows = []
        for st in self.inc.values():
            gt = [e.get("ground_truth") for e in st["events"] if e.get("ground_truth") is not None]
            truth = [e.get("attack_scenario_id") for e in st["events"]]
            rows.append({"incident": st["id"], "technique": st["technique"], "family": st["family"], "site": st["site"],
                         "asset": st["asset"], "events": len(st["events"]), "updates": st["updates"], "severity": st["severity"],
                         "matched_indicators": len(st["matched"]), "repeat": st["prev"] is not None,
                         "co_occurring": len(st["cooccur"]), "first": st["first"], "last": st["last"],
                         "true_event_share": float(np.mean(gt)) if gt else np.nan,
                         "technique_correct": float(np.mean([t == st["technique"] for t in truth]))})
        return pd.DataFrame(rows)


def push_to_opencti(bundle, url=None, token=None, dry_run=True, verify_tls=True):
    """Import the bundle into OpenCTI (update=True keeps ids, so incidents are updated rather than duplicated)."""
    if dry_run or not url:
        return {"dry_run": True, "objects": len(bundle["objects"]),
                "would_call": "OpenCTIApiClient(url, token).stix2.import_bundle_from_json(json, update=True)"}
    from pycti import OpenCTIApiClient
    api = OpenCTIApiClient(url, token, ssl_verify=verify_tls)
    t = time.time(); res = api.stix2.import_bundle_from_json(json.dumps(bundle), update=True)
    return {"dry_run": False, "objects": len(bundle["objects"]), "seconds": round(time.time() - t, 1),
            "returned": len(res[0] if isinstance(res, tuple) else res or [])}
