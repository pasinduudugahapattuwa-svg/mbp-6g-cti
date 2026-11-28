"""CTI test dataset v1.1: the W8 bundle with the five W9 corrections applied.

1. HNDL attack pattern renamed to bulk capture, marked as behaviour.
2. Long-lived classical certificate indicators recast as posture findings (observed data + note).
3. sim:synthetic label on every domain object and relationship.
4. AI patterns added: backdoored model, model abuse, integrity tampering, denial of ML service.
5. PQC patterns added: abnormal PQC/hybrid events, key lifecycle weakness, PQC library flaw exposure.

Usage:  python cti_dataset_v1_1.py <w8_test_dataset_bundle.json>  -> cti_dataset_v1_1_bundle.json
"""
import json, sys, re
import stix2

SIM = "sim:synthetic"; PROJECT = "mbp:w8-testdata"; T = "2026-11-20T09:00:00Z"
NO_LABELS = {"ipv4-addr", "network-traffic", "domain-name", "url", "file", "software", "x509-certificate",
             "extension-definition", "identity", "marking-definition"}


def as_dict(o): return json.loads(o.serialize())


def build(w8_path):
    objs = json.load(open(w8_path))["objects"]
    by_name = {o.get("name"): o for o in objs if o.get("name")}
    author = next(o["id"] for o in objs if o["type"] == "identity")
    rel = lambda s, t, r, d, lab=None: as_dict(stix2.Relationship(source_ref=s, relationship_type=r, target_ref=t,
                                                                description=d, created_by_ref=author,
                                                                labels=[PROJECT] + (lab or [])))
    changes = []

    # 1 rename HNDL pattern
    hndl = next(o for o in objs if o["type"] == "attack-pattern" and "Harvest-now" in o["name"])
    old = hndl["name"]
    hndl["name"] = "Bulk capture of encrypted O-RAN traffic (possible HNDL exposure)"
    hndl["description"] = "Behaviour, not a confirmed attack: bulk capture cannot establish future-decryption intent."
    hndl["labels"] = [l for l in hndl["labels"] if l != "pqc:threat:hndl"] + ["pqc:threat:bulk-capture", "finding:behaviour"]
    changes.append(f"renamed attack pattern '{old}'")

    # 2 certificate indicators -> posture findings
    certs = [o for o in objs if o["type"] == "indicator" and "certificate" in o["name"]]
    drop = {o["id"] for o in certs}
    drop |= {o["id"] for o in objs if o["type"] == "relationship" and (o["source_ref"] in drop or o["target_ref"] in drop)}
    targets = {"O1": "O1 termination on O-DU 1", "A1": "A1 termination on Near-RT RIC"}
    added = []
    for ind in certs:
        iface = "A1" if " A1" in ind["name"] else "O1"
        alg = re.search(r"subject_public_key_algorithm = '([^']+)'", ind["pattern"]).group(1)
        x = stix2.X509Certificate(subject=f"CN={iface.lower()}-test.lab.example", subject_public_key_algorithm=alg,
                                  validity_not_after="2031-01-01T00:00:00Z")
        od = stix2.ObservedData(first_observed=T, last_observed=T, number_observed=1, object_refs=[x.id], created_by_ref=author,
                                labels=["assertion:observed", "source:inventory:crypto-scan", "pqc:posture:classical-long-lived",
                                        "finding:posture", PROJECT, SIM])
        note = stix2.Note(content=f"Posture finding, not an attack: classical ({alg}) certificate on the {iface} termination "
                                  f"valid beyond 2030; raises priority of downgrade or bulk-capture findings on this asset.",
                          object_refs=[od.id], created_by_ref=author, labels=["assertion:analytic", PROJECT, SIM])
        added += [as_dict(x), as_dict(od), as_dict(note),
                  rel(od.id, by_name[targets[iface]]["id"], "related-to", "affected asset")]
        changes.append(f"indicator '{ind['name']}' recast as posture finding")

    # 4 and 5 new attack patterns
    new_aps = [
        ("Backdoored or trojaned RIC model", ["ai:threat:backdoor"], "MITRE ATLAS", "Backdoor ML Model (confirm ID)", "AI model: anomaly detector in traffic-steering xApp", "ai:rel:targets-model"),
        ("Model abuse or misuse in xApp control loops", ["ai:threat:model-abuse"], "MITRE ATLAS", "Erode ML Model Integrity (confirm ID)", "Near-RT RIC (lab site A)", "oran:rel:targets-component"),
        ("Model integrity or supply-chain tampering", ["ai:threat:integrity"], "MITRE ATLAS", "Erode ML Model Integrity (confirm ID)", "AI model: anomaly detector in traffic-steering xApp", "ai:rel:targets-model"),
        ("Denial of ML service", ["ai:threat:dos"], "MITRE ATLAS", "Denial of ML Service (confirm ID)", "AI model: anomaly detector in traffic-steering xApp", "ai:rel:targets-model"),
        ("Abnormal PQC or hybrid handshake events", ["pqc:threat:abnormal-events"], "SHIELD-6G quantum CTI work plan", "PQC endpoint/API abuse", "O1 termination on O-DU 1", "oran:rel:targets-interface"),
        ("PQC key lifecycle or configuration weakness", ["pqc:threat:key-lifecycle", "finding:posture"], "SHIELD-6G quantum CTI work plan", "PQC key lifecycle/configuration", "O1 TLS certificate (O-DU 1)", None),
        ("PQC implementation flaw exposure", ["pqc:threat:implementation-flaw", "finding:posture"], "Week 2 PQC scenario 8", "PQC library vulnerability correlation", "Near-RT RIC (lab site A)", "oran:rel:targets-component"),
    ]
    for name, labs, src, desc, target, rlab in new_aps:
        ap = stix2.AttackPattern(name=name, created_by_ref=author, labels=labs + [PROJECT, SIM],
                                 external_references=[{"source_name": src, "description": desc}])
        added.append(as_dict(ap))
        tgt = by_name.get(target) or next(o for o in objs if o.get("name", "").startswith(target))
        added.append(rel(ap.id, tgt["id"], "related-to", "targets asset", [rlab] if rlab else None))
        changes.append(f"added attack pattern '{name}'")

    out = [o for o in objs if o["id"] not in drop] + added
    # 3 simulation flag on every labelled domain object and relationship
    for o in out:
        if o["type"] not in NO_LABELS and o["type"] != "report":
            if SIM not in o.setdefault("labels", []): o["labels"].append(SIM)
    rep = next(o for o in out if o["type"] == "report")
    rep["name"] = "MBP CTI test dataset v1.1 (W9 corrections)"
    rep["labels"] = [PROJECT, SIM]
    rep["object_refs"] = [o["id"] for o in out if o["type"] not in ("extension-definition", "report")]
    changes.append("sim:synthetic label added to all domain objects and relationships")
    bundle = stix2.parse({"type": "bundle", "id": stix2.Bundle().id, "objects": out}, allow_custom=True)
    return json.loads(bundle.serialize()), changes


if __name__ == "__main__":
    b, ch = build(sys.argv[1] if len(sys.argv) > 1 else "w8_test_dataset_bundle.json")
    json.dump(b, open("cti_dataset_v1_1_bundle.json", "w"), indent=2)
    from collections import Counter
    print(len(b["objects"]), "objects", dict(Counter(o["type"] for o in b["objects"])))
    print("\n".join(ch))
