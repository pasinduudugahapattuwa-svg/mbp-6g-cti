# MBP AI -> CTI detection pipeline v1 (Week 11)

Turns detections from both AI detectors into CTI that is created or updated (never duplicated), linked to the
affected O-RAN or quantum asset and the attack technique, correlated with prior intelligence, scored for severity,
and exported as CTI dataset v1.3 for import into OpenCTI.

## Run it (Windows, Jupyter, no Docker)
1. Unzip; install once: `pip install numpy pandas scikit-learn scipy matplotlib stix2 jupyter`
2. Open `MBP_AI_CTI_Pipeline_W11.ipynb` from this folder.
3. Set `DATA_DIR` in the first cell to the folder holding `quantum_attack_balanced_1M_dataset.csv`.
4. Run All (about 1 to 3 minutes). Outputs go to `pipeline_results/`.
5. When the OpenCTI testbed exists, set `OPENCTI_URL` and `OPENCTI_TOKEN` (and `pip install pycti` matching the
   server version) to import the bundle; otherwise Step 10 is a dry run.

`MBP_AI_CTI_Pipeline_W11_reference_run.ipynb` and `reference_results/` hold the outputs of the reference run.

## Files
| File | Purpose |
|---|---|
| `cti_pipeline.py` | Pipeline: create/update incidents with stable ids and versions, evidence, correlation, severity, analyst-gated promotion, OpenCTI push |
| `event_sources.py` | O-RAN detector v1 events with contacted IPs and domains; quantum detector v2 backend stream; ground-truth evaluation |
| `quantum_*.py`, `telemetry_sim.py` | Detector v2 (quantum) and the O-RAN simulator from Week 10 |
| `offline_checks.py` | 13 checks for the CTI bundle (adds: no duplicate incidents, promotion needs an analyst note, versions move forward) |
| `inputs/` | Week 10 O-RAN detections and CTI dataset v1.1 |

## Rules in one place
- Same technique on the same asset within 30 minutes -> update the open incident (same id, new version); otherwise create.
  A later incident for the same technique and asset is linked to the earlier one as a repeat.
- Replayed events (same event id) are ignored.
- A contacted value that matches a known indicator -> sighting (count, first and last seen) and a new indicator version.
- Severity 1 to 5: attack 2 or behaviour 1, plus one each for confidence 0.8 or higher, indicator match, posture
  weakness on the affected asset, repeat, co-occurring incident on the same cell or O-RAN asset within 60 minutes.
- Indicators are never created automatically: `promote()` needs an analyst name and rationale, skips values seen in
  normal traffic or already known, and writes an analytic note.
