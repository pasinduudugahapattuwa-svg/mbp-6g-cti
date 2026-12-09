# MBP CTI on the UCD dRAX O-RAN testbed (W12–W16)

Connects the MBP AI→CTI pipeline and OpenCTI to the Firecell/Accelleran dRAX testbed (RIC/SMO at 192.168.122.100 on
netslabsvdu2) and evaluates detection without changing the testbed. All server tools only **read** the dRAX Kafka
Databus; nothing is written to it.

## Components

| Where | File | Role |
|---|---|---|
| server | `drax_state_sensor.py` | Databus → `state.jsonl` (DUs, cells, change flags) + `config.jsonl` (config message types/paths, keyed content digests, never values) |
| server | `drax_state_detector.py` (v0.2) | rules → `events_drax.jsonl`: `ran_node_outage`, `rogue_ran_node`, `oran_config_change`, `oran_config_burst`, `ran_mgmt_loss`; `learn --min-support` |
| server | `drax_groups_sensor.py` | Kafka consumer groups on the Databus → `events_groups.jsonl` (`databus_unknown_client`) |
| server | `drax_rogue_client.py` | W13 live scenario: unauthorised read-only Databus client (ground-truth log) |
| server | `drax_e2e_feed.py` | end-to-end latency test feed into a separate test folder |
| laptop | `drax_pull.py` | copies event files from the server as they grow (ssh `tail -F`) |
| laptop | `drax_inject_eval.py` | trace-driven scenarios on real recordings: P/R/F1/TTD, evasion sweeps, baseline poisoning + min-support defence |
| laptop | `drax_crypto_check.py` | W14 crypto posture (TLS version/group, hybrid PQC X25519MLKEM768, plaintext Kafka) → `posture.json` |
| laptop | `drax_score_live.py`, `drax_clock.py` | score live scenario logs vs events; server–laptop clock offset |
| laptop | `opencti_up.ps1` | OpenCTI on Docker Desktop (start later with `docker compose up -d opencti worker`) |
| pipeline (`kit/tb/cti`) | `drax_cti.py`, `run_pipeline_drax.py` | dRAX assets (pool + specific DU/cell/Databus), attack patterns, techniques, posture, incident facet labels |

Data flow: dRAX Databus → sensors (server) → detector → events → `drax_pull` → `run_pipeline_drax --follow --push` → OpenCTI 7 (laptop).

## Detector v0.2 changes (from the W13 trace-driven evaluation)
- a rogue DU that leaves is no longer reported as a DU outage every minute (v0.1 produced ~56 false outage events/h during scenario runs);
- "DU missing" is not reported while CU state itself is silent (reported as `ran_mgmt_loss` instead);
- CU-state silence timed from the last CU state received (alarm after ~30 s instead of ~57 s);
- `learn --min-support F`: profile entries must occur in ≥ F of baseline windows (defence against baseline poisoning);
- batch mode replays recordings record by record (finds silences inside a recording).

## Not covered without the testbed admin
Real DU/cell disruptions, KPM/UE-based AI-attack detection (DU metrics export is off, no UE), xApp deployment,
PQC on real O-RAN interfaces. Trace-driven results use real dRAX background traffic with injected faults; they are
labelled as such.

## Secrets / data not in Git
`~/.drax_digest_key` (server), OpenCTI `.env`, `mbp_opencti_env.ps1`, raw recordings (`drax_data/`), learned
profiles, `posture.json` (security findings about the UCD testbed; share with the admin, not in the repo).
