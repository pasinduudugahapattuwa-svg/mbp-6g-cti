"""Turn quantum detections into STIX 2.1 CTI and merge them with the MBP CTI test dataset.

Adds to CTI dataset v1.1: a quantum execution backend asset (x-quantum-asset extension), seven
quantum attack patterns (Q-7.1 to Q-7.7) with two courses of action, and one incident per detected
attack class (confidence = mean probability the model gave the predicted class), each with observed jobs as evidence (x-quantum-job observables). Output: CTI dataset v1.2.
"""
import json, uuid
import numpy as np, pandas as pd
import stix2
from quantum_data import CLASSES, ATTACKS
from quantum_detector import VERSION

PROJECT, SIM = "mbp:quantum-testdata", "sim:synthetic"
JOB_FIELDS = ["circuit_type", "n_qubits", "circuit_depth", "n_gates_total", "n_two_qubit_gates",
              "normalized_entropy", "prob_max", "exec_time_sec", "source_row"]


def _d(o): return json.loads(o.serialize())


def quantum_knowledge(author_id, now="2026-11-24T09:00:00Z"):
    ext = stix2.ExtensionDefinition(created_by_ref=author_id, name="x-quantum-asset", version="0.1.0",
                                    schema="MBP quantum CTI: quantum execution backends", extension_types=["property-extension"])
    backend = stix2.Infrastructure(
        name="Quantum execution backend (QML jobs: QNN, QSVM, VQC)", infrastructure_types=["undefined"],
        created_by_ref=author_id, labels=["quantum:asset:backend", PROJECT, SIM],
        extensions={ext.id: {"extension_type": "property-extension", "backend_kind": "simulator",
                             "workloads": ["QNN", "QSVM", "VQC"], "max_qubits": 5}}, allow_custom=True)
    aps, rels = {}, []
    for c in ATTACKS:
        tid, name, finding, desc = CLASSES[c]
        aps[c] = stix2.AttackPattern(name=f"{name} ({tid})", description=desc, created_by_ref=author_id,
                                     labels=[f"quantum:threat:{c.replace('_', '-')}", f"finding:{finding}", PROJECT, SIM],
                                     external_references=[{"source_name": "SHIELD-6G W9 taxonomy", "external_id": tid,
                                                           "description": "Q-7 quantum-service misuse"}])
        rels.append(stix2.Relationship(source_ref=aps[c].id, relationship_type="related-to", target_ref=backend.id,
                                       description="targets asset", created_by_ref=author_id,
                                       labels=["quantum:rel:targets-backend", PROJECT, SIM]))
    coa_struct = stix2.CourseOfAction(name="Audit compiled circuits against submitted circuits (gate and SWAP counts)",
                                      created_by_ref=author_id, labels=[PROJECT, SIM])
    coa_noise = stix2.CourseOfAction(name="Compare job noise signatures with backend calibration and reference circuits",
                                     created_by_ref=author_id, labels=[PROJECT, SIM])
    for c in ATTACKS:
        coa = coa_struct if c in ("swap_injection", "gate_insertion") else coa_noise
        rels.append(stix2.Relationship(source_ref=coa.id, relationship_type="mitigates", target_ref=aps[c].id,
                                       created_by_ref=author_id, labels=[PROJECT, SIM]))
    objs = [ext, backend, *aps.values(), coa_struct, coa_noise, *rels]
    return [_d(o) for o in objs], backend.id, {c: a.id for c, a in aps.items()}


def job_observable(row):
    o = {"type": "x-quantum-job", "spec_version": "2.1", "id": f"x-quantum-job--{uuid.uuid4()}"}
    for k in JOB_FIELDS:
        v = row[k]
        o[k] = v.item() if hasattr(v, "item") else (str(v) if k == "circuit_type" else v)
        if isinstance(o[k], float): o[k] = round(o[k], 6)
    return o


def detections_to_stix(test_df, pred, conf, author_id, backend_id, ap_ids, dataset_name, dataset_sha256,
                       examples=5, now="2026-11-24T09:00:00Z", seed=0):
    """One incident per predicted attack class, with up to `examples` observed jobs as evidence."""
    rng = np.random.default_rng(seed); objs = []; summary = []
    df = test_df.assign(pred=pred, conf=conf)
    for c in ATTACKS:
        g = df[df.pred == c]
        if g.empty: continue
        tid, name, finding, _ = CLASSES[c]
        n, correct = len(g), int((g.attack_type == c).sum())
        ex = g.iloc[rng.choice(n, min(examples, n), replace=False)]
        jobs = [job_observable(r) for _, r in ex.iterrows()]
        od = stix2.ObservedData(first_observed=now, last_observed=now, number_observed=n, object_refs=[j["id"] for j in jobs],
                                created_by_ref=author_id, allow_custom=True,
                                labels=["assertion:observed", "source:telemetry:quantum-job-log", PROJECT, SIM])
        inc = stix2.Incident(
            name=f"Suspected {name.lower()} on quantum backend ({n} jobs flagged)", created_by_ref=author_id,
            confidence=int(round(100 * float(g.conf.mean()))),
            description=(f"Automated detection by {VERSION}; hypothesis until an analyst confirms it. "
                         f"Finding class: {finding}. Lab evaluation: {correct} of {n} flagged jobs carry this ground-truth label."),
            labels=["assertion:automated", f"source:detector:{VERSION}", f"finding:{finding}",
                    f"quantum:threat:{c.replace('_', '-')}", PROJECT, SIM],
            external_references=[{"source_name": "dataset", "description": dataset_name,
                                  "hashes": {"SHA-256": dataset_sha256}}])
        rel = lambda t, d: stix2.Relationship(source_ref=inc.id, relationship_type="related-to", target_ref=t,
                                              description=d, created_by_ref=author_id, labels=[PROJECT, SIM])
        objs += jobs + [_d(od), _d(inc), _d(rel(od.id, "evidence")), _d(rel(backend_id, "affected asset")),
                        _d(rel(ap_ids[c], "suspected technique"))]
        summary.append({"class": c, "id": tid, "finding": finding, "jobs_flagged": n,
                        "correct_share": round(correct / n, 3), "confidence": int(round(100 * float(g.conf.mean())))})
    return objs, pd.DataFrame(summary)


def build_bundle(base_bundle_path, test_df, pred, conf, dataset_name, dataset_sha256, out_path):
    base = json.load(open(base_bundle_path))["objects"]
    author = next(o["id"] for o in base if o["type"] == "identity")
    know, backend, aps = quantum_knowledge(author)
    inc, summary = detections_to_stix(test_df, pred, conf, author, backend, aps, dataset_name, dataset_sha256)
    objs = base + know + inc
    rep = next(o for o in objs if o["type"] == "report")
    rep["name"] = "MBP CTI test dataset v1.2 (O-RAN, AI, PQC and quantum-service detections)"
    rep["object_refs"] = [o["id"] for o in objs if o["type"] not in ("extension-definition", "report")]
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objs}
    json.dump(bundle, open(out_path, "w"), indent=2)
    return bundle, summary
