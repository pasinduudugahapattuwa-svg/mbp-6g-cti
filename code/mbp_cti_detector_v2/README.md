# MBP CTI detector v2 – quantum attack detection

Detector v2 adds detection of attacks on quantum circuit executions, trained and tested on the two
quantum attack datasets (1,000,000 jobs each), and writes its detections into the MBP CTI test
dataset as STIX 2.1 incidents (CTI dataset v1.2). Detector v1 for synthetic O-RAN telemetry is
unchanged and included in `oran_v1/`.

## Run it in your own Jupyter notebook (Windows, no Docker)

1. Unzip this folder, for example to `C:\Users\<you>\mbp_cti_detector_v2`.
2. Install the packages once (Anaconda Prompt or PowerShell):

       pip install numpy pandas scikit-learn scipy matplotlib stix2 jupyter

3. Start Jupyter, open `MBP_CTI_Quantum_Detector.ipynb` from this folder.
4. In the first code cell set `DATA_DIR` to the folder holding
   `quantum_attack_balanced_1M_dataset.csv` and `quantum_attack_unbalanced_1M_dataset.csv`, e.g.
   `DATA_DIR = r"C:\Users\<you>\Downloads"`.
5. Run All. About 7 to 10 minutes for the full data on an 8 GB laptop; `SAMPLE_ROWS = 200_000` gives a
   two-minute check. Results, figures and the CTI bundle go to `quantum_results/`.
   If the notebook was opened from another folder, add `os.chdir(r"C:\path\to\mbp_cti_detector_v2")` at the top of the first cell.

`MBP_CTI_Quantum_Detector_reference_run.ipynb` is the same notebook already run on the full
datasets, so you can compare your outputs with it.

## What the detector may and may not use

| Columns | Used? | Why |
|---|---|---|
| Circuit structure, output-distribution statistics, execution time (20 columns) | Yes | What a real job log contains |
| 22 attack-parameter columns (`swap_intensity` … `tr_coherence_est`) | No | They describe the injected attack, are zero for every clean job, and are written into shifted columns (e.g. thermal-relaxation T1/T2 under `swap_intensity`, `n_swaps`); 17 of them are zero everywhere |
| `has_noise_model` | No | 1 exactly for the five noise-based attacks |
| `attack_type`, `attack_label` | Labels only | Ground truth |

A model given only the excluded columns identifies the attack class 85% of the time without
looking at the job, which is why they are blocked; `quantum_features.py` stops the run if any of
them reaches the features. Other data notes: both files are sorted by class (the split is shuffled
and stratified), and execution time has a few extreme values. Execution time is also about equal for every class
within a file but differs between files (median clean job 0.25 s vs 0.13 s), so it reflects run conditions rather
than attacks; it is off by default (`USE_TIMING = False`) because with it the model learns shortcuts that fail on the
other file.

## Files

| File | Purpose |
|---|---|
| `MBP_CTI_Quantum_Detector.ipynb` | The notebook to run (12 steps, each explained) |
| `quantum_data.py` | Loading, audit, leakage list, class mapping to the W9 taxonomy (Q-7.1 to Q-7.7) |
| `quantum_features.py` | 34 features (36 with timing) incl. deviation from clean jobs of the same circuit type and size; execution time off by default |
| `quantum_detector.py` | Gradient-boosted detector, thresholds, batch-level detection, anomaly and unseen-attack tests |
| `quantum_cti.py` | Quantum backend asset, attack patterns, detections to STIX incidents, CTI dataset v1.2 |
| `offline_checks.py` | CTI bundle checks v1.2 (10 checks incl. no leaked fields in job evidence) |
| `cti_dataset_v1_1_bundle.json` | Input CTI dataset (O-RAN, AI, PQC) from Week 10 |
| `oran_v1/` | Detector v1 for synthetic O-RAN telemetry (Week 10), unchanged |

## Attack classes and how they are reported

| Class | ID | Reported as |
|---|---|---|
| SWAP gate injection | Q-7.1 | attack |
| Malicious gate insertion | Q-7.2 | attack |
| Depolarizing noise injection | Q-7.3 | behaviour |
| Amplitude damping injection | Q-7.4 | behaviour |
| Measurement tampering | Q-7.5 | attack |
| Pulse-level attack | Q-7.6 | attack |
| Thermal relaxation injection | Q-7.7 | behaviour |

Noise-type classes are reported as behaviour because natural hardware noise can produce the same
signature; a detection means "abnormal noise signature, check against backend calibration".
These datasets cover attacks on quantum computation (W9 class Q-7, quantum-service misuse), not
post-quantum cryptography in network protocols (Q-1 to Q-6).


## Reference results (full data, `USE_TIMING = False`, run time 7.2 min)

With the same package versions your run gives the same numbers (fixed seeds); other scikit-learn versions
may shift them slightly. `reference_results/` and
`MBP_CTI_Quantum_Detector_reference_run.ipynb` hold the full outputs.

| Attack class | F1, single job (8-class) | Detected, single job at 5% false alarms | Detected, batch of 20 jobs at 1% false alarms | Detected when unseen in training |
|---|---|---|---|---|
| SWAP gate injection | 0.98 | 1.00 | 1.00 | 0.77 |
| Malicious gate insertion | 0.98 | 0.99 | 1.00 | 0.60 |
| Depolarizing noise injection | 0.50 | 0.81 | 1.00 | 0.95 |
| Amplitude damping injection | 0.38 | 0.21 | 0.97 | 0.22 |
| Measurement tampering | 0.61 | 0.97 | 1.00 | 1.00 |
| Pulse-level attack | 0.15 | 0.49 | 1.00 | 0.60 |
| Thermal relaxation injection | 0.25 | 0.18 | 0.82 | 0.28 |

- Balanced dataset: accuracy 0.641, macro F1 0.569. Attack-or-clean at a 5% clean false-alarm rate: precision 0.97, recall 0.66.
- Unbalanced dataset: macro F1 0.534 unweighted, 0.562 with class weights (rare attacks found more often, more clean jobs flagged).
- Cross-file: balanced model on unbalanced test macro F1 0.525; unbalanced model on balanced test 0.529.
- Anomaly model (isolation forest) alone finds 1.2% of attacks: attacked jobs are not outliers in these data.
- CTI dataset v1.2: 263 objects, 10 of 10 offline checks passed.

**What this means:** structural tampering is clear on single jobs; noise-type attacks need several jobs from the
same backend to be judged together, which assumes the attack persists across jobs (the datasets carry no backend or
time identifiers, so batches are formed from jobs of one class).
