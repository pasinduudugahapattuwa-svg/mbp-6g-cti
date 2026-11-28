"""Offline checks of the CTI test dataset (no OpenCTI needed).
v1.1: sim: and finding: namespaces and the simulation-flag rule.
v1.2: quantum objects (x-quantum-job, x-quantum-asset, quantum: labels) and check 10 (no attack-parameter fields in job evidence).
v1.3: pipeline objects (x-detection-window, cti: labels) and checks 11 to 13 (no duplicate incidents, promoted indicators
      backed by an analyst note, versions move forward in time).

Run:  python offline_checks.py w8_test_dataset_bundle.json   -> offline_check_results.json
"""
import json, sys
from collections import Counter
import stix2
from stix2patterns.validator import run_validator

SCO = {"ipv4-addr", "ipv6-addr", "network-traffic", "domain-name", "url", "file", "software",
       "x509-certificate", "artifact", "process", "user-account", "mac-addr", "x-quantum-job", "x-detection-window"}
# (source type, relationship type, target type) defined in STIX 2.1 for the pairs this model uses
ALLOWED = {("infrastructure", "consists-of", "infrastructure"), ("infrastructure", "communicates-with", "infrastructure"),
           ("infrastructure", "has", "vulnerability"), ("attack-pattern", "targets", "vulnerability"),
           ("indicator", "indicates", "attack-pattern"), ("course-of-action", "mitigates", "attack-pattern"),
           ("course-of-action", "mitigates", "vulnerability")}
NAMESPACES = ("oran:", "6g:", "ai:", "pqc:", "assertion:", "source:", "mbp:", "sim:", "finding:", "quantum:", "cti:")
ASSERTION_REQUIRED = {"incident", "note", "observed-data", "indicator"}
EXT_REQUIRED = {"x-oran-asset": ["oran_role"], "x-ai-asset": ["asset_kind"], "x-crypto-asset": ["algorithm", "pqc_status"],
                "x-quantum-asset": ["backend_kind"]}

def run(path):
    raw = json.load(open(path))
    objs = raw["objects"]; by_id = {o["id"]: o for o in objs}
    ext_names = {o["id"]: o["name"] for o in objs if o["type"] == "extension-definition"}
    res = {}

    def record(name, failures, total, note=""):
        res[name] = {"checked": total, "failed": len(failures), "pass": not failures,
                     "failures": failures[:20], "note": note}

    # 1 parse and round trip
    f = []
    for o in objs:
        try:
            parsed = stix2.parse(o, allow_custom=True)
            again = parsed if isinstance(parsed, dict) else json.loads(parsed.serialize())
            if again != o: f.append(o["id"])
        except Exception as e:
            f.append(f"{o['id']}: {e}")
    record("1_parse_round_trip", f, len(objs))

    # 2 indicator pattern syntax
    f = [f"{o['name']}: {err}" for o in objs if o["type"] == "indicator" for err in run_validator(o["pattern"])]
    record("2_pattern_syntax", f, sum(o["type"] == "indicator" for o in objs))

    # 3 relationship types valid for the object pair, or related-to with meaning stated
    rels = [o for o in objs if o["type"] == "relationship"]; f = []
    for r in rels:
        s, t = by_id[r["source_ref"]]["type"], by_id[r["target_ref"]]["type"]
        tt = "sco" if t in SCO else t
        if r["relationship_type"] == "related-to":
            if not (r.get("description") or any(":rel:" in l for l in r.get("labels", []))):
                f.append(f"related-to without stated meaning: {r['id']}")
        elif (s, r["relationship_type"], t) not in ALLOWED and not (s == "infrastructure" and r["relationship_type"] == "consists-of" and tt == "sco"):
            f.append(f"{s} {r['relationship_type']} {t}")
    record("3_relationship_validity", f, len(rels))

    # 4 referential integrity
    f = []
    def refs(o):
        for k, v in o.items():
            if k.endswith("_ref") and isinstance(v, str): yield v
            if k.endswith("_refs") and isinstance(v, list): yield from v
    for o in objs:
        for r in refs(o):
            if r not in by_id and not r.startswith("marking-definition--"): f.append(f"{o['id']} -> {r}")
    record("4_referential_integrity", f, len(objs))

    # 5 label policy: namespaced labels; assertion label on derived objects; project label on SDO/SRO
    f = []
    for o in objs:
        labels = o.get("labels", [])
        f += [f"{o['id']}: non-namespaced label '{l}'" for l in labels if not l.startswith(NAMESPACES)]
        if o["type"] in ASSERTION_REQUIRED and sum(l.startswith("assertion:") for l in labels) != 1:
            f.append(f"{o['type']} {o.get('name', o['id'])}: needs exactly one assertion label")
        if o["type"] not in SCO | {"extension-definition", "identity", "sighting"} and not any(l.startswith("mbp:") for l in labels):
            f.append(f"{o['id']}: missing project label")
        if o["type"] not in SCO | {"extension-definition", "identity", "sighting", "report"} and "sim:synthetic" not in labels:
            f.append(f"{o['id']}: missing simulation flag")
    record("5_label_policy", f, len(objs))

    # 6 extensions: each infrastructure has one project extension with required properties
    infra = [o for o in objs if o["type"] == "infrastructure"]; f = []
    for o in infra:
        exts = {ext_names.get(k): v for k, v in o.get("extensions", {}).items() if k in ext_names}
        if len(exts) != 1: f.append(f"{o['name']}: {len(exts)} project extensions"); continue
        (n, v), = exts.items()
        f += [f"{o['name']}: missing {p}" for p in EXT_REQUIRED[n] if p not in v]
    record("6_extension_completeness", f, len(infra))

    # 7 AI model digest is not a file hash
    f = []
    for o in infra:
        for k, v in o.get("extensions", {}).items():
            if ext_names.get(k) == "x-ai-asset" and v.get("asset_kind") == "model":
                if v.get("digest_semantics") != "model-artifact" or "hashes" in o: f.append(o["name"])
    record("7_ai_digest_semantics", f, sum(1 for o in infra if "ai:asset:model" in o.get("labels", [])))

    # 8 Week 2 relationship chain: vulnerability -> component -> interface -> attack -> mitigation
    def has_edge(s_name, rtype, t_name):
        return any(r["relationship_type"] == rtype and by_id[r["source_ref"]].get("name", "").startswith(s_name)
                   and by_id[r["target_ref"]].get("name", "").startswith(t_name) for r in rels)
    chain = [("xApp: traffic steering", "has", "CVE-TEST-0001"), ("Near-RT RIC", "consists-of", "xApp: traffic steering"),
             ("Near-RT RIC", "consists-of", "E2 termination"), ("Malicious or compromised xApp", "related-to", "E2 termination"),
             ("Malicious or compromised xApp", "targets", "CVE-TEST-0001"), ("Enforce signed xApp", "mitigates", "Malicious or compromised xApp")]
    f = [" ".join(c) for c in chain if not has_edge(*c)]
    record("8_week2_relationship_chain", f, len(chain))

    # 9 every incident links to evidence, an affected asset and a suspected technique
    incs = [o for o in objs if o["type"] == "incident"]; f = []
    for i in incs:
        d = {r["description"] for r in rels if r["source_ref"] == i["id"] and r.get("description")}
        missing = {"evidence", "affected asset", "suspected technique"} - d
        if missing: f.append(f"{i['name']}: missing {sorted(missing)}")
    record("9_incident_context", f, len(incs))

    # 10 quantum job evidence never carries the excluded attack-parameter fields (leakage guard)
    jobs = [o for o in objs if o["type"] == "x-quantum-job"]
    excluded = {"swap_intensity", "n_swaps", "gate_ins_intensity", "n_insertions", "dp_error_rate", "has_noise_model",
                "attack_type", "attack_label"}
    f = [f"{o['id']}: {sorted(set(o) & excluded)}" for o in jobs if set(o) & excluded]
    record("10_quantum_evidence_no_leakage", f, len(jobs))

    # 11 pipeline incidents are unique per (technique, asset, first seen)
    ext_ids = {k for k, v in ext_names.items() if v == "x-mbp-detection"}
    keys = [tuple(v.get(x) for x in ("technique", "asset_key", "first_seen"))
            for o in objs if o["type"] == "incident" for k, v in o.get("extensions", {}).items() if k in ext_ids]
    f = [str(k) for k, n in Counter(keys).items() if n > 1]
    record("11_no_duplicate_pipeline_incidents", f, len(keys))

    # 12 every promoted indicator is referenced by an analyst note
    promoted = [o for o in objs if o["type"] == "indicator" and "cti:promoted" in o.get("labels", [])]
    noted = {r for o in objs if o["type"] == "note" and "assertion:analytic" in o.get("labels", []) for r in o["object_refs"]}
    f = [o["id"] for o in promoted if o["id"] not in noted]
    record("12_promotion_needs_analyst_note", f, len(promoted))

    # 13 modified is not before created
    f = [o["id"] for o in objs if "created" in o and "modified" in o and o["modified"] < o["created"]]
    record("13_versions_move_forward", f, sum("modified" in o for o in objs))

    summary = {"bundle": path, "objects": len(objs), "by_type": dict(Counter(o["type"] for o in objs)),
               "checks_passed": sum(v["pass"] for v in res.values()), "checks_total": len(res),
               "stix2_version": stix2.__version__}
    return {"summary": summary, "checks": res}

if __name__ == "__main__":
    out = run(sys.argv[1] if len(sys.argv) > 1 else "cti_dataset_v1_3_bundle.json")
    json.dump(out, open("offline_check_results.json", "w"), indent=2)
    print(json.dumps(out["summary"], indent=1))
    for k, v in out["checks"].items():
        print(f"{k:32s} {'PASS' if v['pass'] else 'FAIL'}  ({v['checked']} checked, {v['failed']} failed)")
        for x in v["failures"][:5]: print("    -", x)
