"""Rule-based and statistical detectors for the W9 classes that are not per-minute telemetry anomalies.

AI-1 poisoning (batch drift), AI-2/AI-6 model integrity (digest), Q-1 downgrade (handshake rule),
Q-2/Q-4/Q-6 posture checks. All inputs are synthetic lab records.
"""
import hashlib
import numpy as np, pandas as pd
from scipy.stats import ks_2samp

KPM = ["prb_util", "cqi_mean", "dl_thp_mbps", "active_ues", "ho_fail_rate"]


# ---- AI-1: training-data poisoning as batch drift -----------------------------------------
def poison(batch, frac, rng):
    b = batch.copy(); k = int(round(frac * len(b)))
    i = rng.choice(len(b), k, replace=False)
    b.iloc[i, b.columns.get_loc("dl_thp_mbps")] *= rng.uniform(1.4, 1.8, k)   # crafted "normal-looking" samples
    b.iloc[i, b.columns.get_loc("cqi_mean")] -= rng.uniform(0.5, 1.5, k)
    if "thp_ratio_log" in b:   # keep the derived feature consistent with the altered values
        exp = (b.prb_util * 100 * 0.15 * b.cqi_mean).clip(lower=1e-3)
        b["thp_ratio_log"] = np.log((b.dl_thp_mbps + 1e-3) / exp)
    return b


KPM_PLUS = KPM + ["thp_ratio_log"]   # adds the physical-consistency feature


def drift_score(batch, reference, cols=KPM):
    return max(ks_2samp(batch[c], reference[c]).statistic for c in cols)


def evaluate_drift(ref, val_pool, test_pool, seed=0, batch=500, n_clean=200, n_poison=50,
                   fracs=(0.05, 0.10, 0.20, 0.30), fpr=0.01, cols=KPM):
    rng = np.random.default_rng(seed)
    sample = lambda pool: pool.iloc[rng.choice(len(pool), batch, replace=False)]
    thr = np.quantile([drift_score(sample(val_pool), ref, cols) for _ in range(n_clean)], 1 - fpr)
    clean = np.mean([drift_score(sample(test_pool), ref, cols) > thr for _ in range(n_clean)])
    det = {str(f): float(np.mean([drift_score(poison(sample(test_pool), f, rng), ref, cols) > thr
                                   for _ in range(n_poison)])) for f in fracs}
    return {"threshold_ks": float(thr), "clean_batch_false_alarm_rate": float(clean),
            "poisoned_batch_detection_rate": det, "batch_size": batch, "features": list(cols)}


# ---- AI-2 / AI-6: model integrity --------------------------------------------------------
def digest_check(registry, deployed):
    """registry: {model_id: (sha256, signed)}; deployed: {model_id: sha256}."""
    out = []
    for mid, h in deployed.items():
        reg = registry.get(mid)
        if reg is None: out.append((mid, "attack", "model not in registry"))
        elif reg[0] != h: out.append((mid, "attack", "deployed digest differs from registry"))
        elif not reg[1]: out.append((mid, "posture", "registry entry unsigned"))
    return out


def integrity_test(seed=0, n=20, tampered=3, unsigned=2):
    rng = np.random.default_rng(seed)
    reg = {f"model-{i}": (hashlib.sha256(f"m{i}".encode()).hexdigest(), True) for i in range(n)}
    dep = {k: v[0] for k, v in reg.items()}
    t = rng.choice(n, tampered + unsigned, replace=False)
    for i in t[:tampered]: dep[f"model-{i}"] = hashlib.sha256(f"evil{i}".encode()).hexdigest()
    for i in t[tampered:]: reg[f"model-{i}"] = (reg[f"model-{i}"][0], False)
    found = digest_check(reg, dep)
    return {"models": n, "tampered": tampered, "unsigned": unsigned,
            "flagged_attack": sum(f[1] == "attack" for f in found),
            "flagged_posture": sum(f[1] == "posture" for f in found)}


# ---- Q-1: PQC / hybrid downgrade ---------------------------------------------------------
HYBRID, CLASSICAL = "X25519MLKEM768", "X25519"


def handshakes(n=20000, seed=0):
    rng = np.random.default_rng(seed)
    kind = rng.choice(["normal", "legacy_client", "server_misconfig", "downgrade"], n, p=[0.87, 0.06, 0.04, 0.03])
    client_offers_hybrid = kind != "legacy_client"
    server_supports_hybrid = kind != "server_misconfig"
    selected = np.where(kind == "normal", HYBRID, CLASSICAL)
    client_log_missing = rng.random(n) < 0.02          # sensor gap
    return pd.DataFrame({"truth": kind, "client_offers_hybrid": client_offers_hybrid,
                         "server_supports_hybrid": server_supports_hybrid, "selected": selected,
                         "client_log_missing": client_log_missing})


def downgrade_rule(h):
    """DR-D1: hybrid offered by the client and supported by the server, but classical selected."""
    out = np.full(len(h), "normal", dtype=object)
    classical = h.selected == CLASSICAL
    out[classical & h.client_log_missing] = "unknown"
    ok = ~h.client_log_missing
    out[classical & ok & h.client_offers_hybrid & h.server_supports_hybrid] = "attack"
    out[classical & ok & ~h.client_offers_hybrid] = "posture"
    out[classical & ok & h.client_offers_hybrid & ~h.server_supports_hybrid] = "posture"
    return out


def evaluate_downgrade(seed=0):
    h = handshakes(seed=seed); pred = downgrade_rule(h)
    ct = pd.crosstab(h.truth, pred).to_dict()
    att = h.truth == "downgrade"
    return {"handshakes": len(h), "confusion": {k: {r: int(v) for r, v in d.items()} for k, d in ct.items()},
            "downgrade_recall": float((pred[att] == "attack").mean()),
            "attack_precision": float((h.truth[pred == "attack"] == "downgrade").mean()),
            "posture_never_attack": bool(((pred == "attack") & h.truth.isin(["legacy_client", "server_misconfig"])).sum() == 0)}


# ---- Q-2 / Q-4 / Q-6: posture checks -----------------------------------------------------
VULNERABLE_PQC_LIBS = {("example-pqc-lib", "1.0.0")}   # fictitious library and version, test inventory only


def posture_scan(inventory, today="2026-11-20"):
    t = pd.Timestamp(today); out = []
    for nf in inventory:
        if nf["kex_mode"] == "classical" and pd.Timestamp(nf["cert_not_after"]) > pd.Timestamp("2030-01-01"):
            out.append((nf["name"], "Q-2", "classical-only key exchange with certificate valid beyond 2030"))
        if nf["cert_alg"] == "RSA" and nf["key_bits"] < 3072:
            out.append((nf["name"], "Q-2", f"RSA {nf['key_bits']}-bit certificate"))
        if (t - pd.Timestamp(nf["key_rotated"])).days > 365:
            out.append((nf["name"], "Q-4", "key not rotated for over a year"))
        if (nf["pqc_lib"], nf["pqc_lib_version"]) in VULNERABLE_PQC_LIBS:
            out.append((nf["name"], "Q-6", f"{nf['pqc_lib']} {nf['pqc_lib_version']} on vulnerable list"))
    return out


def test_inventory():
    return [
        {"name": "SMO", "kex_mode": "hybrid", "cert_alg": "ECDSA", "key_bits": 256, "cert_not_after": "2031-01-01", "key_rotated": "2026-06-01", "pqc_lib": "example-pqc-lib", "pqc_lib_version": "1.2.0"},
        {"name": "Near-RT RIC", "kex_mode": "hybrid", "cert_alg": "ECDSA", "key_bits": 256, "cert_not_after": "2028-01-01", "key_rotated": "2026-03-01", "pqc_lib": "example-pqc-lib", "pqc_lib_version": "1.0.0"},
        {"name": "Non-RT RIC", "kex_mode": "hybrid", "cert_alg": "ECDSA", "key_bits": 384, "cert_not_after": "2029-06-01", "key_rotated": "2026-09-01", "pqc_lib": "example-pqc-lib", "pqc_lib_version": "1.2.0"},
        {"name": "O-DU 1", "kex_mode": "classical", "cert_alg": "ECDSA", "key_bits": 256, "cert_not_after": "2031-01-01", "key_rotated": "2025-05-01", "pqc_lib": "none", "pqc_lib_version": ""},
        {"name": "O-CU-CP 1", "kex_mode": "classical", "cert_alg": "RSA", "key_bits": 2048, "cert_not_after": "2027-12-01", "key_rotated": "2026-01-15", "pqc_lib": "none", "pqc_lib_version": ""},
        {"name": "O-Cloud", "kex_mode": "hybrid", "cert_alg": "ECDSA", "key_bits": 256, "cert_not_after": "2028-06-01", "key_rotated": "2026-10-01", "pqc_lib": "example-pqc-lib", "pqc_lib_version": "1.2.0"},
    ]
