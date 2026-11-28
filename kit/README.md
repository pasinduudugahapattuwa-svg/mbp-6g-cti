# MBP srsRAN validation kit v1 (Weeks 11 to 16)

Builds a single-host O-RAN testbed on Ubuntu 24.04 (srsRAN Project gNB + srsUE over ZeroMQ, Open5GS 5G core,
O-RAN SC Near-RT RIC with E2SM-KPM/RC, OpenCTI) and validates the MBP AI->CTI work on it: live ingestion (W12),
AI-attack scenarios (W13), quantum/PQC scenarios with the quantum attack datasets (W14), tuning and dashboard (W15),
final demo and handover (W16). The step-by-step guide with every command is the Word runbook
`srsRAN_Testbed_Validation_Runbook_W11-W16.docx`.

## Order of work

| Where | Step | Command |
|---|---|---|
| Windows | export model, code, datasets, versions | `python windows\export_from_windows.py` (edit 4 paths first) |
| Ubuntu | 0 host check | `scripts/00_host_check.sh` |
| Ubuntu | 1 packages, Docker, tshark | `scripts/01_install_base.sh` then log out and in |
| Ubuntu | 2 gNB (srsRAN Project, ZMQ) | `scripts/02_build_srsran_project.sh` |
| Ubuntu | 3 srsUE (srsRAN 4G, ZMQ) | `scripts/03_build_srsran_4g.sh` |
| Ubuntu | 4 Open5GS + Near-RT RIC | `scripts/04_get_core_and_ric.sh` |
| Ubuntu | 5 OpenSSL 3.5 (ML-KEM) | `scripts/05_build_openssl35.sh` |
| Ubuntu | 6 OpenCTI | `scripts/06_opencti_up.sh` |
| Ubuntu | 7 Python env + Windows files | `scripts/07_python_env.sh ~/mbp_transfer_to_ubuntu.zip` |
| Ubuntu | start / check / stop | `scripts/tb_up.sh RUN_ID`, `scripts/tb_status.sh`, `scripts/tb_down.sh` |
| Ubuntu | repeated runs (W13–W15) | `scripts/run_plans.sh PLAN PREFIX N [START]` |
| Ubuntu | W16 live demo | `scripts/demo_live.sh start RUN_ID scripted\|presenter\|idle`, then `scripts/demo_live.sh stop RUN_ID` |
| Ubuntu | W16 handover package | `scripts/make_handover.sh [DIR] [REPORTS_DIR] [--with-data]` |

## Folders

| Folder | Contents |
|---|---|
| `scripts/` | install, start, stop, status, smoke test (bash); settings in `common.env` |
| `tb/xapps/` | `mbp_kpm_logger_xapp.py`: E2SM-KPM subscriber writing JSON lines (runs in the RIC xApp container) |
| `tb/sensors/` | KPM copier, RIC xApp sensor (process + sha256 inventory), core-network TLS/flow sensor (tshark), KPM stdout fallback parser |
| `tb/services/` | ML/QML lab service (the AI asset and the quantum job service), request log = ML sensor |
| `tb/clients/` | ML client (normal, extraction, DoS, evasion), PQC TLS client, quantum dataset replay |
| `tb/scenarios/` | scenario runner with plans w12, w13, w14, w15 and ground-truth log |
| `tb/detect/` | window features, testbed detector (LORO evaluation, train, live detect), quantum detector v2 live |
| `tb/cti/` | W11 pipeline on testbed events (+ live OpenCTI push and latency), incident evaluation, W15 tuning |
| `tb/dashboard/` | W15 HTML dashboard |
| `tb/selftest/` | synthetic runs to test the analysis chain without the testbed (numbers are not results) |
| `windows/` | `export_from_windows.py` |

## Self-test without the testbed (any Linux/Windows Python)

```
export TB=/tmp/mbp_selftest MBP_PIPELINE_DIR=~/mbp_tb/code/mbp_cti_pipeline_v1
python tb/selftest/synth_runs.py --out $TB/data --plan w13 --runs 4
python tb/detect/tb_detector.py loro --runs $TB/data/w13-synth0{1..4} --out $TB/results/w13
```

Synthetic numbers only prove the code runs; results for the reports come from the testbed runs.
