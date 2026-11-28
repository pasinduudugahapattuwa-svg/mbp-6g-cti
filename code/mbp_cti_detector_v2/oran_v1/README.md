# MBP 6G CTI – AI detector v1 and dataset v1 (Week 10)

Synthetic O-RAN lab telemetry with labelled normal and attack data, a telemetry-plus-CTI feature
set, AI detector v1 (supervised and unsupervised), rule detectors for the Week 9 classes that are
not per-minute anomalies, and the CTI test dataset v1.1 with the Week 9 corrections.

All data is synthetic (`simulation_flag = synthetic`). Results show the pipeline works and what
the detectors can and cannot do on lab-style data; they are not a measure of performance on real
O-RAN traffic.

| File | Purpose |
|---|---|
| `telemetry_sim.py` | Synthetic telemetry: 10 runs x 6 cells x 24 h, 7 attack classes, 4 benign-anomaly types |
| `features.py` | 39 features per cell-minute, incl. physical-consistency ratio and CTI indicator hits |
| `detector.py` | Random forest (supervised) and isolation forest (unsupervised); metrics; detection events |
| `rules.py` | AI-1 poisoning drift, AI-2/AI-6 digest check, Q-1 downgrade rule, Q-2/Q-4/Q-6 posture scan |
| `run_w10.py` | Runs everything; writes `data/`, `results/`, `figures/` |
| `cti_dataset_v1_1.py` | Applies the W9 corrections to the W8 CTI bundle |
| `offline_checks.py` | CTI bundle checks (v1.1 adds `sim:` and `finding:` labels and the simulation-flag rule) |
| `cti_dataset_v1_1_bundle.json` | CTI test dataset v1.1 (168 objects) |
| `W10_detector_v1.ipynb` | Same steps for Jupyter |

## Set-up (Windows, no Docker)
    pip install numpy pandas scikit-learn scipy matplotlib stix2

## Run (about 2 minutes)
    python run_w10.py --bundle cti_dataset_v1_1_bundle.json

In Jupyter, use `import run_w10; R = run_w10.main("cti_dataset_v1_1_bundle.json")` after
`os.chdir` to this folder (do not paste the script into a cell).

Outputs: `data/telemetry_v1.csv.gz`, `data/features_v1.csv.gz`, `results/w10_results.json`,
`results/detections_v1.jsonl` (input to Week 11), `figures/*.png`.
