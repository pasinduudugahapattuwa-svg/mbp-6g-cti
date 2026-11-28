"""Synthetic O-RAN lab telemetry with labelled attack episodes (W10 dataset v1).

One run = several cells x 24 h at one-minute resolution. Each row is one cell-minute with KPM,
E2, RIC API, xApp control, inference-service, PQC endpoint and traffic-mirroring counters, plus
the peers contacted (semicolon-separated) (used for CTI indicator matching). Attack and benign-anomaly episodes are
injected with ground-truth labels. Everything is synthetic: simulation_flag = "synthetic".
"""
import numpy as np, pandas as pd

ATTACKS = {   # label -> (W9 class, finding class)
    "rogue_xapp_e2":   ("C-1 rogue xApp abusing E2", "attack"),
    "evasion":         ("AI-3 evasion", "attack"),
    "model_extraction":("AI-4 model extraction", "attack"),
    "model_abuse":     ("AI-5 model abuse", "attack"),
    "ml_dos":          ("AI-7 denial of ML service", "attack"),
    "pqc_abnormal":    ("Q-3 abnormal PQC/hybrid events", "attack"),
    "bulk_capture":    ("Q-5 bulk capture (possible HNDL exposure)", "behaviour"),
}
BENIGN_EVENTS = ["flash_crowd", "retraining_burst", "cert_rotation", "diagnostic_mirror"]
IOC_IPS = ["198.51.100.23", "198.51.100.24", "198.51.100.25", "203.0.113.10"]   # from the W8 CTI bundle
IOC_DOMAINS = ["xapp-updates.example.net", "ric-telemetry-sync.example.org"]
BENIGN_PEERS = [f"10.0.0.{i}" for i in range(20, 40)]


def _diurnal(minutes, peak=0.75, base=0.15, rng=None):
    h = (minutes / 60.0) % 24
    shape = 0.5 * (1 - np.cos(2 * np.pi * (h - 4) / 24))          # low ~04:00, high ~16:00
    return base + (peak - base) * shape


def simulate_run(run_id, seed, n_cells=6, hours=24, attack_episodes=14, benign_episodes=8):
    rng = np.random.default_rng(seed)
    T = hours * 60
    rows = []
    for cell in range(n_cells):
        m = np.arange(T)
        load = np.clip(_diurnal(m) * rng.uniform(0.8, 1.2) + rng.normal(0, 0.04, T), 0.02, 0.98)
        cqi = np.clip(rng.normal(10.5 - 2.5 * load, 0.8), 1, 15)
        eff = 0.15 * cqi                                           # bit/s/Hz, simple CQI mapping
        dl = load * 100 * eff * rng.normal(1, 0.05, T)             # Mbps over 100 MHz
        ues = np.round(load * 120 + rng.normal(0, 4, T)).clip(0)
        df = pd.DataFrame({
            "run_id": run_id, "seed": seed, "cell": f"cell-{cell}", "minute": m,
            "prb_util": load, "cqi_mean": cqi, "dl_thp_mbps": dl, "ul_thp_mbps": dl * rng.uniform(0.25, 0.35, T),
            "active_ues": ues, "sinr_db": 2 + 1.6 * cqi + rng.normal(0, 1, T),
            "ho_attempts": rng.poisson(2 + 10 * load), "rrc_attempts": rng.poisson(5 + 40 * load),
            "e2_ind_msgs": rng.poisson(60, T), "e2_ctrl_msgs": rng.poisson(6, T), "e2_unknown_xapp_msgs": 0,
            "api_queries": rng.poisson(20, T), "api_callers": rng.integers(2, 5, T),
            "api_top_caller_share": rng.uniform(0.3, 0.55, T), "api_input_entropy": rng.normal(3.0, 0.25, T),
            "ctrl_actions": rng.poisson(4, T), "ctrl_flips": rng.poisson(0.2, T), "ctrl_conflicts": rng.poisson(0.05, T),
            "infer_latency_ms": rng.gamma(9, 1.2, T), "infer_errors": rng.poisson(0.1, T),
            "pqc_handshakes": rng.poisson(30, T), "pqc_hs_failures": rng.poisson(0.3, T), "pqc_malformed": rng.poisson(0.02, T),
            "mirror_mb": 0.0, "label": "normal", "episode_id": "", "benign_event": "",
        })
        df["ho_success"] = rng.binomial(df["ho_attempts"], 0.97)
        df["peers"] = [str(rng.choice(BENIGN_PEERS)) for _ in range(T)]
        rows.append(df)
    d = pd.concat(rows, ignore_index=True)

    def window(dur_lo, dur_hi):
        cell = f"cell-{rng.integers(n_cells)}"; start = int(rng.integers(30, T - dur_hi - 1))
        dur = int(rng.integers(dur_lo, dur_hi)); idx = d.index[(d.cell == cell) & d.minute.between(start, start + dur - 1)]
        return idx, cell, start, dur

    # benign anomalies: realistic sources of false positives
    for k in range(benign_episodes):
        ev = BENIGN_EVENTS[k % len(BENIGN_EVENTS)]; idx, *_ = window(15, 45)
        if ev == "flash_crowd":
            d.loc[idx, "prb_util"] = np.clip(d.loc[idx, "prb_util"] + 0.25, 0, 0.99)
            d.loc[idx, "dl_thp_mbps"] = d.loc[idx, "prb_util"] * 100 * 0.15 * d.loc[idx, "cqi_mean"]
            d.loc[idx, "active_ues"] += 40; d.loc[idx, "rrc_attempts"] += rng.poisson(40, len(idx))
        elif ev == "retraining_burst":
            d.loc[idx, "api_queries"] += rng.poisson(120, len(idx)); d.loc[idx, "api_top_caller_share"] = rng.uniform(0.6, 0.8, len(idx))
        elif ev == "cert_rotation":
            d.loc[idx, "pqc_hs_failures"] += rng.poisson(4, len(idx))
        elif ev == "diagnostic_mirror":
            d.loc[idx, "mirror_mb"] = rng.uniform(5, 40, len(idx))
        d.loc[idx, "benign_event"] = ev

    # attack episodes (round-robin over classes so every run has every class)
    labels = list(ATTACKS)
    for k in range(attack_episodes):
        lab = labels[k % len(labels)]; idx, cell, start, dur = window(10, 30); n = len(idx)
        if lab == "rogue_xapp_e2":
            d.loc[idx, "e2_ctrl_msgs"] += rng.poisson(25, n); d.loc[idx, "e2_unknown_xapp_msgs"] = rng.poisson(15, n)
            hit = rng.random(n) < 0.6   # 60% of minutes contact an indicator from the CTI bundle
            d.loc[idx, "peers"] = [f"{rng.choice(IOC_IPS)};{rng.choice(IOC_DOMAINS)}" if h else str(rng.choice(BENIGN_PEERS)) for h in hit]
        elif lab == "evasion":     # crafted KPMs: each value plausible, but throughput inconsistent with PRB and CQI
            d.loc[idx, "dl_thp_mbps"] = d.loc[idx, "dl_thp_mbps"] * rng.uniform(1.6, 2.2, n)
            d.loc[idx, "cqi_mean"] = np.clip(d.loc[idx, "cqi_mean"] - rng.uniform(1.0, 2.0, n), 1, 15)
        elif lab == "model_extraction":
            d.loc[idx, "api_queries"] += rng.poisson(150, n); d.loc[idx, "api_top_caller_share"] = rng.uniform(0.85, 0.99, n)
            d.loc[idx, "api_input_entropy"] = rng.normal(4.6, 0.2, n)
        elif lab == "model_abuse":
            d.loc[idx, "ctrl_actions"] += rng.poisson(10, n); d.loc[idx, "ctrl_flips"] += rng.poisson(6, n)
            d.loc[idx, "ctrl_conflicts"] += rng.poisson(3, n)
            d.loc[idx, "ho_success"] = rng.binomial(d.loc[idx, "ho_attempts"], 0.85)
        elif lab == "ml_dos":
            d.loc[idx, "infer_latency_ms"] = rng.gamma(9, 6.0, n); d.loc[idx, "infer_errors"] += rng.poisson(4, n)
            d.loc[idx, "api_queries"] += rng.poisson(60, n)
        elif lab == "pqc_abnormal":
            d.loc[idx, "pqc_hs_failures"] += rng.poisson(6, n); d.loc[idx, "pqc_malformed"] += rng.poisson(5, n)
        elif lab == "bulk_capture":
            d.loc[idx, "mirror_mb"] = rng.uniform(150, 400, n)
        d.loc[idx, "label"] = lab; d.loc[idx, "episode_id"] = f"{run_id}-ep{k:02d}"

    d["ground_truth"] = (d.label != "normal").astype(int)
    d["simulation_flag"] = "synthetic"
    d["timestamp"] = pd.Timestamp("2026-11-16T00:00:00Z") + pd.to_timedelta(d.minute, unit="m")
    return d


def simulate(n_runs=10, base_seed=1000):
    return pd.concat([simulate_run(f"run{r:02d}", base_seed + r) for r in range(n_runs)], ignore_index=True)
