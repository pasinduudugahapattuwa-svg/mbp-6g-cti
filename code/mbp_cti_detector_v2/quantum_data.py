"""Loading, auditing and splitting the quantum attack datasets.

The datasets hold one row per quantum circuit execution (QNN, QSVM or VQC job): circuit structure,
output-distribution statistics, execution time, and the injected attack. Only what a real job log
would contain may be used for detection. The attack-parameter columns describe the injected attack
itself (and are written into shifted columns), and has_noise_model is 1 exactly for the noise-based
attacks, so all of them are excluded from every model. They are kept only for the audit.
"""
import hashlib, os
import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split

LABEL_COLS = ["attack_type", "attack_label"]
OBSERVABLE = ["n_qubits", "circuit_depth", "n_gates_total", "n_single_qubit_gates", "n_two_qubit_gates",
              "gate_density", "circuit_type", "n_outcomes", "entropy", "normalized_entropy", "prob_std",
              "prob_max", "prob_min", "prob_range", "prob_cv", "purity_proxy", "most_common_count",
              "least_common_count", "outcome_ratio", "exec_time_sec"]
ATTACK_PARAM_COLS = ["swap_intensity", "n_swaps", "gate_ins_intensity", "n_insertions", "dp_error_rate",
                     "dp_purity_proxy", "dp_uniformity_score", "ad_damping_param", "ad_coherence_factor",
                     "ad_pop_asymmetry", "ad_pop_ratio", "mt_flip_prob", "mt_uniformity", "mt_parity_deviation",
                     "pl_detuning_mag", "pl_phase_coherence", "pl_oscillation_metric", "tr_t1", "tr_t2",
                     "tr_gate_time", "tr_decay_ratio", "tr_coherence_est"]
LEAK_COLS = ATTACK_PARAM_COLS + ["has_noise_model"]

# attack_type -> (taxonomy ID, readable name, finding class, short explanation)
# Noise-type attacks are "behaviour": natural hardware noise can produce the same signature, so a
# detection means "abnormal noise signature", to be checked against backend calibration data.
CLASSES = {
    "clean":                 ("-",     "Clean execution",              "none",      "No attack"),
    "swap_injection":        ("Q-7.1", "SWAP gate injection",          "attack",    "Extra SWAP gates added to the compiled circuit"),
    "gate_insertion":        ("Q-7.2", "Malicious gate insertion",     "attack",    "Extra gates inserted into the circuit"),
    "depolarizing_noise":    ("Q-7.3", "Depolarizing noise injection", "behaviour", "Output pushed towards a uniform distribution"),
    "amplitude_damping":     ("Q-7.4", "Amplitude damping injection",  "behaviour", "Energy loss biases outputs towards |0>"),
    "measurement_tampering": ("Q-7.5", "Measurement tampering",        "attack",    "Readout results flipped or altered"),
    "pulse_level_attack":    ("Q-7.6", "Pulse-level attack",           "attack",    "Control pulses detuned or distorted"),
    "thermal_relaxation":    ("Q-7.7", "Thermal relaxation injection", "behaviour", "Shortened T1/T2 coherence"),
}
ATTACKS = [c for c in CLASSES if c != "clean"]


def sha256(path, block=1 << 22):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(block), b""): h.update(chunk)
    return h.hexdigest()


def load(path, sample_rows=None, seed=42):
    """Read one dataset with compact dtypes; optional stratified sample for quick runs."""
    dtypes = {c: "float32" for c in OBSERVABLE + ATTACK_PARAM_COLS if c != "circuit_type"}
    dtypes.update({"circuit_type": "category", "attack_type": "category", "attack_label": "int8",
                   "has_noise_model": "int8"})
    df = pd.read_csv(path, dtype=dtypes)
    missing = set(OBSERVABLE + LABEL_COLS) - set(df.columns)
    if missing: raise ValueError(f"{os.path.basename(path)} is missing columns: {sorted(missing)}")
    if sample_rows and sample_rows < len(df):
        df, _ = train_test_split(df, train_size=sample_rows, stratify=df.attack_type, random_state=seed)
    df["attack_type"] = df.attack_type.astype(str)
    df["source_row"] = df.index.astype("int64")          # row number in the original file (evidence reference)
    return df.reset_index(drop=True)


def audit(df):
    """Data-quality and leakage audit: what is wrong with the columns that must not be used."""
    clean = df.attack_type == "clean"
    present = [c for c in ATTACK_PARAM_COLS if c in df]
    nonzero_by_class = (df.groupby("attack_type")[present].agg(lambda s: (s != 0).mean())
                        if present else pd.DataFrame())
    out = {
        "rows": len(df),
        "class_counts": df.attack_type.value_counts().to_dict(),
        "circuit_types": df.circuit_type.value_counts().to_dict(),
        "missing_values": int(df[OBSERVABLE].isna().sum().sum()),
        "attack_params_zero_for_all_clean_rows": bool((df.loc[clean, present] == 0).all().all()) if present else None,
        "attack_param_columns_all_zero": [c for c in present if (df[c] == 0).all()],
        "has_noise_model_by_class": df.groupby("attack_type").has_noise_model.mean().round(3).to_dict()
                                    if "has_noise_model" in df else {},
        "exec_time_over_60s": int((df.exec_time_sec > 60).sum()),
        "exec_time_negative": int((df.exec_time_sec < 0).sum()),
        "file_sorted_by_class": bool((df.attack_type != df.attack_type.shift()).sum() <= len(CLASSES)),
        "exec_time_median_by_class": df.exec_time_sec.astype("float64").groupby(df.attack_type).median().round(3).to_dict(),
    }
    return out, nonzero_by_class


def split(df, seed=42, val=0.15, test=0.15):
    """Stratified train / validation / test split (the files are sorted by class, so shuffling matters)."""
    tr, rest = train_test_split(df, test_size=val + test, stratify=df.attack_type, random_state=seed)
    va, te = train_test_split(rest, test_size=test / (val + test), stratify=rest.attack_type, random_state=seed)
    return tr.reset_index(drop=True), va.reset_index(drop=True), te.reset_index(drop=True)
