# MBP / SHIELD-6G – AI→CTI for 6G O-RAN: code, models and results (Sep–Dec 2026)

Handover package of the MBP CTI work: the AI→CTI pipeline (W11), the srsRAN O-RAN testbed validation kit (W11–W16),
the trained detectors, all testbed results and the weekly reports.

| Folder | Contents |
|---|---|
| `kit/` | srsRAN validation kit: install scripts, testbed start/stop/status, sensors, scenarios, detectors, CTI driver, tuning, dashboard, demo and this packager. Step-by-step guide: `kit/srsRAN_Testbed_Validation_Runbook_W11-W16.docx` |
| `code/mbp_cti_pipeline_v1/` | W11 AI→CTI pipeline (STIX 2.1, CTI dataset v1.1, offline checks) – unchanged on the testbed |
| `code/mbp_cti_detector_v2/` | W10 quantum detector code and notebooks (if present) |
| `models/` | `tb_detector_v2.joblib` (testbed detector, trained on 13 W13/W14 runs), `quantum_detector_v2.*` (W10 model) |
| `results/` | per week: evaluations, CTI bundles, incident tables, latency, tuning sweeps, HTML dashboards |
| `reports/` | weekly reports W4–W16 and the final technical report |
| `opencti/` | export of the OpenCTI custom dashboard |
| `environment/` | versions of every component, Python packages (Ubuntu and Windows) |
| `RESULTS_SUMMARY.txt` | key numbers of every evaluation, generated from `results/` |

## Prototype v2 settings (chosen in W15 on tuning runs, confirmed on a held-out run)
Testbed detector v2, threshold 0.5, one 30 s window; quantum detector v2, alarm from the 2nd consecutive 20-job window;
pipeline merge gap 5 min; one incident per quantum attack; co-occurrence only across detector families on the same target
within 2 min (`results/w15/tuning/chosen.json`).

## Headline results (srsRAN testbed, single host, emulated radio – see the reports for limits)
| Week | Result |
|---|---|
| W11 | testbed commissioned: 16/16 health checks, E2SM-KPM via Near-RT RIC xApp, pipeline reproduced on Ubuntu (13/13 checks) |
| W12 | live O-RAN → CTI ingestion: detection → queryable in OpenCTI p95 0.52 s (W2 target < 5 s) |
| W13 | AI attacks: window F1 0.956 (leave-one-run-out), 35/35 attack instances → incidents, 0 false |
| W14 | quantum/PQC: 47/47 instances detected, incident F1 0.97; PQC downgrade F1 0.97, bulk capture 1.00; known-indicator sightings |
| W15 | tuning: errors 5 → 0 on tuning runs; held-out 9/9 detected, 0 false, F1 1.00 |
| W16 | live demonstration of prototype v2: `results/w16/` |

## Reproduce
On Ubuntu 24.04: follow `kit/README.md` (install steps 0–7), then the runbook section of each week. Everything runs from
`kit/scripts/` and `~/mbp_tb/code/tb/`. Raw run data (sensor logs, ground truth) is archived separately
(`mbp_testbed_data_*.tgz`) when made with `--with-data`.

Secrets are not included: create `~/mbp_tb/opencti.env` and the OpenCTI `.env` with `kit/scripts/06_opencti_up.sh`.
Lab data only (label `sim:testbed`); incidents are automated hypotheses until an analyst confirms them.
