"""Features for the quantum detector: observable job-log fields plus deviations from a clean baseline.

The baseline is the median of clean jobs with the same circuit type and qubit count, learned from
the TRAINING split only. "How far is this job from a normal job of the same kind" is the quantum
counterpart of the physical-consistency feature in detector v1.

Execution time is off by default (use_timing=False): in these files it reflects the machine and run
conditions of each file (median clean job 0.25 s in one, 0.13 s in the other) rather than the attack,
and with it the model learns shortcuts that do not transfer between files.
"""
import numpy as np, pandas as pd
from quantum_data import OBSERVABLE, LEAK_COLS, LABEL_COLS

NUMERIC = [c for c in OBSERVABLE if c != "circuit_type"]
BASE = ["circuit_depth", "n_gates_total", "n_two_qubit_gates", "n_single_qubit_gates", "gate_density",
        "normalized_entropy", "prob_max", "purity_proxy", "prob_cv", "log_exec_time"]
TIMING = ["log_exec_time", "log_exec_time_vs_clean"]
KEYS = ["circuit_type", "n_qubits"]


class BaselineFeatures:
    def __init__(self, use_timing=False):
        self.use_timing = use_timing

    def fit(self, train):
        t = self._prep(train[train.attack_type == "clean"])
        self.table = t.groupby(KEYS, observed=True)[BASE].median()
        self.global_ = t[BASE].median()
        self.types = sorted(train.circuit_type.astype(str).unique())
        return self

    @staticmethod
    def _prep(df):
        d = df.copy()
        d["circuit_type"] = d.circuit_type.astype(str)
        d["log_exec_time"] = np.log1p(d.exec_time_sec.clip(lower=0))
        return d

    def transform(self, df):
        d = self._prep(df)
        base = d[KEYS].merge(self.table, left_on=KEYS, right_index=True, how="left")[BASE]
        base = base.fillna(self.global_)
        X = d[NUMERIC].astype("float32").copy()
        X["exec_time_sec"] = d.log_exec_time.astype("float32")          # heavy-tailed: use log
        X = X.rename(columns={"exec_time_sec": "log_exec_time"})
        for c in BASE:
            X[f"{c}_vs_clean"] = (d[c].values - base[c].values).astype("float32")
        X["depth_ratio_vs_clean"] = (d.circuit_depth / base.circuit_depth.clip(lower=1)).astype("float32")
        X["two_qubit_share"] = (d.n_two_qubit_gates / d.n_gates_total.clip(lower=1)).astype("float32")
        X["gates_per_layer"] = (d.n_gates_total / d.circuit_depth.clip(lower=1)).astype("float32")
        X["outcome_coverage"] = (d.n_outcomes / (2.0 ** d.n_qubits)).astype("float32")
        for t in self.types:
            X[f"type_{t}"] = (d.circuit_type == t).astype("float32")
        if not self.use_timing:
            X = X.drop(columns=TIMING)
        bad = set(X.columns) & set(LEAK_COLS + LABEL_COLS)
        assert not bad, f"leakage guard: excluded columns reached the features: {bad}"
        return X
