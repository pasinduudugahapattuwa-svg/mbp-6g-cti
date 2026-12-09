"""UCD dRAX testbed knowledge for the MBP CTI pipeline (used by run_pipeline_drax.py).

Adds to the prior intelligence (CTI dataset v1.1 + quantum knowledge):
  * O-RAN assets of the dRAX testbed (x-oran-asset): the O-DU pool, the O-CU-CP and the SMO / Near-RT RIC (the
    technique-level assets the pipeline uses for severity and correlation), and - v2, 8 Dec 2026 - the specific
    assets inside them: DU 0-235, DU 0-238, cell PCI 3, cell PCI 4 and the Kafka Databus, linked with consists-of.
    Every incident is linked to its technique-level asset AND to the specific asset named by its asset key, so an
    analyst sees which DU or cell is affected. An asset key that is not a known asset (e.g. a rogue DU) gets an
    infrastructure object labelled oran:unregistered when its first incident is created;
  * attack patterns for the dRAX detector findings (configuration changes reuse the dataset's "O1/O2 management-plane
    intrusion"), including v2's "Unauthorised O-RAN management-bus client" (drax_groups_sensor.py);
  * optional crypto-posture findings from drax_crypto_check.py (posture.json): observed-data labelled finding:posture
    on the affected asset (raises the severity of incidents on it, as in the MBP pipeline) plus a readable Note;
and registers the techniques with the pipeline, plus the event files events_drax.jsonl and events_groups.jsonl.
dRAX incidents get the labels mbp:drax-testbed, oran:asset:<asset key> and cti:technique:<technique> (dashboard facets).
Objects have fixed ids and timestamps, so repeated runs and pushes update the same OpenCTI entities.
"""
import json, uuid
import stix2

NS = uuid.UUID("7d3f2b8e-4c1a-4f6e-9b2d-5a8c0e1f3d47")
CREATED = "2026-12-07T00:00:00.000Z"
CREATED_V2 = "2026-12-08T00:00:00.000Z"
SITE = "ucd-drax-1"
LABELS = ["mbp:drax-testbed", "sim:testbed"]

DU_POOL, CUCP, RIC = "O-DU pool (UCD dRAX testbed)", "O-CU-CP (UCD dRAX testbed)", "SMO / Near-RT RIC (UCD dRAX testbed)"

# technique -> (attack pattern name, technique-level asset name, family), as cti_pipeline.TECHNIQUES
TECHNIQUES = {
    "ran_node_outage":        ("RAN node outage or disruption", DU_POOL, "classical"),
    "rogue_ran_node":         ("Rogue or unregistered RAN node", CUCP, "classical"),
    "oran_config_change":     ("O1/O2 management-plane intrusion", DU_POOL, "classical"),
    "oran_config_burst":      ("Abnormal O-RAN configuration activity", DU_POOL, "classical"),
    "ran_mgmt_loss":          ("Loss of RAN management-plane visibility", RIC, "classical"),
    "databus_unknown_client": ("Unauthorised O-RAN management-bus client", RIC, "classical"),
}

ASSETS = [  # name, O-RAN role, description
    (DU_POOL, "o-du", "Accelleran O-DUs of the UCD dRAX testbed: 0-235 serving cell PCI 4 and 0-238 serving cell PCI 3. "
                      "Incidents also link to the specific DU or cell."),
    (CUCP, "o-cu-cp", "Accelleran CU-CP 1 managed by dRAX; its DU list is the reference for known RAN nodes."),
    (RIC, "near-rt-ric", "Firecell / Accelleran dRAX RIC with the cell-wrapper management service (Kafka Databus)."),
]

# asset key -> (name, role, parent asset name, description)   (v2: specific assets)
SPECIFIC = {
    "du-0-235": ("DU 0-235 (UCD dRAX testbed)", "o-du", DU_POOL, "Accelleran O-DU 0-235 (192.168.60.14), serves cell PCI 4."),
    "du-0-238": ("DU 0-238 (UCD dRAX testbed)", "o-du", DU_POOL, "Accelleran O-DU 0-238 (192.168.60.13), serves cell PCI 3."),
    "cell-4":   ("Cell PCI 4 (UCD dRAX testbed)", "cell", "DU 0-235 (UCD dRAX testbed)", "Served cell PCI 4 of DU 0-235; dRAX cell-wrapper name cell-4."),
    "cell-3":   ("Cell PCI 3 (UCD dRAX testbed)", "cell", "DU 0-238 (UCD dRAX testbed)", "Served cell PCI 3 of DU 0-238; dRAX cell-wrapper name cell-3."),
    "drax-databus": ("Kafka Databus (UCD dRAX testbed)", "mgmt-bus", RIC,
                     "dRAX Kafka Databus (bootstrap 192.168.122.100:31090) carrying CU state and cell-wrapper configuration messages."),
}
TECH_ASSET_KEYS = {"drax-ric-1": RIC}          # asset keys that ARE a technique-level asset (no extra link)

PATTERNS = [  # name, description (patterns not already in CTI dataset v1.1)
    ("RAN node outage or disruption",
     "A DU stops being operational, a served cell is deactivated, or a known DU disappears from the CU's DU list."),
    ("Rogue or unregistered RAN node",
     "A DU that is not in the approved baseline connects to the CU (possible rogue or misconfigured RAN node)."),
    ("Abnormal O-RAN configuration activity",
     "Configuration updates to DU/cell paths at a rate far above the learned baseline."),
    ("Loss of RAN management-plane visibility",
     "Cell-wrapper beacons or CU state stop arriving, so RAN state can no longer be observed."),
    ("Unauthorised O-RAN management-bus client",
     "A client that is not in the approved baseline joins the O-RAN management bus (Kafka consumer group on the dRAX "
     "Databus); on an unauthenticated bus it can read RAN state and configuration messages."),
]


def _id(kind, *parts): return f"{kind}--{uuid.uuid5(NS, kind + '|' + '|'.join(parts))}"


def _common(base, created=CREATED):
    author = next(o["id"] for o in base if o["type"] == "identity")
    marking = next((o.get("object_marking_refs") for o in base if o["type"] == "infrastructure"), None)
    c = dict(created_by_ref=author, created=created, modified=created, allow_custom=True)
    if marking: c["object_marking_refs"] = marking
    return c


def _ext(base): return next(o["id"] for o in base if o["type"] == "extension-definition" and o["name"] == "x-oran-asset")


def _infra(base, name, role, desc, labels=(), created=CREATED):
    return stix2.Infrastructure(id=_id("infrastructure", name), name=name, description=desc,
                                infrastructure_types=["undefined"], labels=[f"oran:role:{role}", *labels] + LABELS,
                                extensions={_ext(base): {"extension_type": "property-extension", "oran_role": role,
                                                         "site": SITE, "criticality": "high"}}, **_common(base, created))


def _rel(base, src, rtype, tgt, desc, created=CREATED):
    return stix2.Relationship(id=_id("relationship", src, rtype, tgt, desc), source_ref=src, relationship_type=rtype,
                              target_ref=tgt, description=desc, labels=LABELS, **_common(base, created))


def posture_objects(base, posture):
    """Crypto-posture findings (drax_crypto_check.py posture.json) -> observed-data (finding:posture) + Note."""
    out, c = [], _common(base, CREATED_V2)
    for f in posture.get("findings", []):
        if not f.get("finding"): continue
        when = f.get("observed", CREATED_V2)
        ip = stix2.IPv4Address(value=f["host"])
        nt = stix2.NetworkTraffic(dst_ref=ip.id, dst_port=int(f["port"]), protocols=[p for p in ("tcp", f.get("app")) if p])
        od = stix2.ObservedData(id=_id("observed-data", "posture", f["endpoint"], f["finding"]), first_observed=when,
                                last_observed=when, number_observed=1, object_refs=[ip.id, nt.id],
                                labels=["assertion:observed", "source:inventory:crypto-scan", f"pqc:posture:{f['finding']}",
                                        "finding:posture"] + LABELS, **c)
        targets = [_id("infrastructure", RIC)]
        if f.get("asset_key") in SPECIFIC: targets.append(_id("infrastructure", SPECIFIC[f["asset_key"]][0]))
        rels = [_rel(base, od.id, "related-to", t, "affected asset", CREATED_V2) for t in targets]
        note = stix2.Note(id=_id("note", "posture", f["endpoint"], f["finding"]), abstract=f"Crypto posture: {f['endpoint']} - {f['finding']}",
                          content=f.get("summary", json.dumps(f)), object_refs=[od.id] + targets,
                          labels=["assertion:observed", "finding:posture"] + LABELS, **c)
        out += [ip, nt, od, *rels, note]
    return out


def objects(base, posture=None):
    """STIX objects to add to the prior intelligence (only those not in `base` yet)."""
    have = {(o["type"], o.get("name")) for o in base}
    c = _common(base)
    out = []
    for name, role, desc in ASSETS:
        if ("infrastructure", name) not in have: out.append(_infra(base, name, role, desc))
    for key, (name, role, parent, desc) in SPECIFIC.items():
        if ("infrastructure", name) in have: continue
        o = _infra(base, name, role, desc + f" Asset key in incidents: {key}.", created=CREATED_V2)
        out += [o, _rel(base, _id("infrastructure", parent), "consists-of", o.id, "part of", CREATED_V2)]
    for name, desc in PATTERNS:
        if ("attack-pattern", name) in have: continue
        out.append(stix2.AttackPattern(id=_id("attack-pattern", name), name=name, description=desc,
                                       labels=["oran:threat"] + LABELS, **c))
    if posture: out += posture_objects(base, posture)
    return [json.loads(o.serialize()) for o in out]


def _ensure_asset(pipe, key, when):
    """Id of the specific infrastructure for an incident asset key (created on the fly for unknown keys)."""
    if key in TECH_ASSET_KEYS: return None
    if key in SPECIFIC: return _id("infrastructure", SPECIFIC[key][0])
    name = f"{key} (unregistered, UCD dRAX testbed)"; iid = _id("infrastructure", name)
    if iid not in pipe.store:
        role = "o-du" if key.startswith("du-") else ("cell" if key.startswith("cell-") else "unknown")
        base = list(pipe.store.values())
        o = _infra(base, name, role, f"Asset key {key} seen in a detection but not in the testbed's asset list "
                                     "(e.g. a rogue or unregistered RAN node).", labels=["oran:unregistered"], created=when)
        pipe._put(json.loads(o.serialize()))
        r = _rel(base, iid, "related-to", _id("infrastructure", CUCP), "seen in the CU's DU list", when)
        pipe._put(json.loads(r.serialize()))
    return iid


def register(rp, posture_file=None):
    """Plug the dRAX knowledge into run_pipeline_tb (module `rp`) before rp.run() is called."""
    rp.cp.TECHNIQUES.update(TECHNIQUES)
    posture = json.load(open(posture_file)) if posture_file else None
    base_prior = rp.prior

    def prior():
        base = base_prior()
        return base + objects(base, posture)
    rp.prior = prior
    for f in ("events_drax.jsonl", "events_groups.jsonl"):
        if f not in rp.EVENT_FILES: rp.EVENT_FILES = tuple(rp.EVENT_FILES) + (f,)
    cls = rp.cp.CTIPipeline
    if getattr(cls, "_drax_specific", False): return
    orig, orig_write = cls._rel, cls._write_incident

    def _write_incident_labels(self, iid):
        """dRAX incidents also carry facet labels for OpenCTI dashboards: testbed, asset key and technique."""
        orig_write(self, iid); st = self.inc[iid]
        if st["site"] != SITE: return
        o = dict(self.store[iid])
        o["labels"] = list(dict.fromkeys(o.get("labels", []) + ["mbp:drax-testbed", f"oran:asset:{st['asset']}",
                                                                 f"cti:technique:{st['technique']}"]))
        self.store[iid] = o
    cls._write_incident = _write_incident_labels

    def _rel_specific(self, src, rtype, tgt, desc, labels=(), when=None):
        rid = orig(self, src, rtype, tgt, desc, labels, when)
        if desc == "affected asset" and src in getattr(self, "inc", {}):
            aid = _ensure_asset(self, self.inc[src]["asset"], when or CREATED_V2)
            if aid and aid != tgt and aid in self.store:
                orig(self, src, "related-to", aid, "affected asset (specific)", labels, when)
        return rid
    cls._rel = _rel_specific; cls._drax_specific = True
