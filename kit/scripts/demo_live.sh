#!/usr/bin/env bash
# W16 live demonstration of prototype v2: testbed + live detectors + live AI->CTI pipeline into OpenCTI,
# with the settings chosen in W15 (results/w15/tuning/chosen.json).
#
#   demo_live.sh start [RUN_ID] [scripted|presenter|idle]
#       scripted  : all 12 W15 scenarios, 90 s each, 60 s gaps, 2 min baseline (about 32 min), then stop yourself
#       presenter : prints one command per scenario; start them by hand while you talk (default list = 6 scenarios)
#       idle      : testbed + live detection only (start scenarios yourself)
#   demo_live.sh stop [RUN_ID]
#       closes the live pipeline cleanly (final OpenCTI push + results), stops the testbed, evaluates the demo run
#       against its ground truth and builds the HTML dashboard: results/w16/RUN_ID/
source "$(dirname "$0")/lib.sh"
ACTION="${1:-}"; RUN_ID="${2:-w16-demo}"; MODE="${3:-scripted}"
PY="$VENV/bin/python"; CODE="$TB/code/tb"; RUN="$DATA/$RUN_ID"; OUT="$TB/results/w16/$RUN_ID"
MODEL="$MODELS/tb_detector_v2.joblib"; CHOSEN="$TB/results/w15/tuning/chosen.json"
DEMO_LIST="benign_legacy_tls_client rogue_xapp model_extraction pqc_downgrade bulk_capture quantum_gate_insertion"

usage() { echo "usage: $0 start [RUN_ID] [scripted|presenter|idle]   |   $0 stop [RUN_ID]"; exit 1; }

settings() {
  [ -f "$CHOSEN" ] || die "missing $CHOSEN (run the W15 tuning first)"
  read -r THR MW GAP QMW QMERGE COOC CW < <("$PY" -c 'import json, sys
c = json.load(open(sys.argv[1]))["chosen"]
print(c["thr"], int(c["min_windows"]), c["merge_gap_min"], int(c["quantum_min_windows"]),
      "on" if c["quantum_merge"] else "off", c["cooc"], c["corr_window_min"])' "$CHOSEN") \
    || die "cannot read the settings in $CHOSEN"
  QM_FLAG=""; [ "$QMERGE" = on ] && QM_FLAG="--quantum-merge"
}

start() {
  [ -f "$MODEL" ] || die "missing $MODEL (W15 step 2)"
  [ -r "$TB/opencti.env" ] || die "missing $TB/opencti.env (scripts/06_opencti_up.sh)"
  settings
  say "Prototype v2 settings (from W15): threshold $THR, windows $MW, merge gap $GAP min, quantum windows $QMW, one incident per quantum attack $QMERGE, co-occurrence $COOC $CW min"
  "$KIT_DIR/scripts/tb_up.sh" "$RUN_ID"
  local n
  for n in 1 2 3 4; do      # like run_plans.sh: sensors, ML client and PQC handshakes need a moment after start-up
    if [ "$n" = 1 ]; then sleep 30; else sleep 20; fi
    "$KIT_DIR/scripts/tb_status.sh" && break
    [ "$n" = 4 ] && die "health checks still failing after 90 s - fix before the demo (scripts/tb_down.sh, then start again)"
    warn "some checks not ready yet - checking again in 20 s"
  done
  mkdir -p "$OUT"
  say "Live detection and CTI (tmux windows det, qdet, cti)"
  tmux new-window -t mbp -n det "$PY $CODE/detect/tb_detector.py detect --run $RUN --model $MODEL --thr $THR --min-windows $MW --follow 2>&1 | tee -i $OUT/detector.log; sleep infinity"
  tmux new-window -t mbp -n qdet "$PY $CODE/detect/quantum_live.py detect --run $RUN --follow --min-windows $QMW 2>&1 | tee -i $OUT/quantum_detector.log; sleep infinity"
  tmux new-window -t mbp -n cti ". $TB/opencti.env; $PY $CODE/cti/run_pipeline_tb.py --runs $RUN --out $OUT --follow --push --merge-gap-min $GAP --cooc $COOC --corr-window-min $CW $QM_FLAG 2>&1 | tee -i $OUT/pipeline.log; sleep infinity"
  sleep 8
  for p in "tb_detector.py detect --run $RUN" "quantum_live.py detect --run $RUN" "run_pipeline_tb.py --runs $RUN"; do
    pgrep -f "$p" >/dev/null && ok "running: ${p%% *}" || die "not running: ${p%% *} (tmux attach -t mbp, see its window)"
  done
  echo "Watch: tmux attach -t mbp  (Ctrl-b then n = next window; cti shows every incident with detect->query time)"
  echo "OpenCTI: http://localhost:8080  -> Events -> Incidents (label sim:testbed) and your W15 custom dashboard"
  case "$MODE" in
    scripted)
      say "Scripted demo: 12 scenarios, 90 s each (about 32 min). Ctrl-C stops the plan safely."
      "$PY" "$CODE/scenarios/scenario_runner.py" --plan w15 --baseline 120 --duration 90 --gap 60 --run-dir "$RUN" 2>&1 | tee -i "$OUT/plan.log" || true
      ok "plan finished - when you have shown the results: $0 stop $RUN_ID" ;;
    presenter)
      say "Presenter demo: run these one at a time in a second terminal (90 s each + 30 s gap)"
      for s in $DEMO_LIST; do echo "$PY $CODE/scenarios/scenario_runner.py --only $s --duration 90 --gap 30 --run-dir $RUN"; done
      echo; echo "afterwards: $0 stop $RUN_ID" ;;
    idle) ok "testbed and live detection running; afterwards: $0 stop $RUN_ID" ;;
    *) usage ;;
  esac
}

stop() {
  local t0; t0=$(date +%s)
  say "Closing the live pipeline (final OpenCTI push and results)"
  if pkill -INT -f "run_pipeline_tb.py --runs $RUN"; then
    for ((i = 0; i < 180; i++)); do
      [ "$(stat -c %Y "$OUT/pipeline_tb_results.json" 2>/dev/null || echo 0)" -ge "$t0" ] && break; sleep 1
    done
    [ "$(stat -c %Y "$OUT/pipeline_tb_results.json" 2>/dev/null || echo 0)" -ge "$t0" ] && ok "pipeline results written" \
      || warn "no final pipeline results after 180 s (see tmux window cti)"
  else
    warn "live pipeline was not running"
  fi
  "$KIT_DIR/scripts/tb_down.sh"
  say "Evaluating the demo run against its ground truth"
  cd "$CODE"
  "$PY" detect/build_windows.py "$RUN" | tail -1 || true
  [ -s "$RUN/ground_truth.jsonl" ] || { warn "no scenarios were run: nothing to evaluate"; return 0; }
  "$PY" cti/eval_tb.py --runs "$RUN" --incidents "$OUT/incidents.csv" --out "$OUT" >/dev/null
  "$PY" dashboard/make_dashboard.py --results "$OUT" --runs "$RUN" --title "MBP 6G CTI - W16 live demonstration ($RUN_ID)"
  "$PY" - "$OUT" <<'EOF'
import json, os, sys
import pandas as pd
o = sys.argv[1]
e = json.load(open(os.path.join(o, "incident_eval.json"))); p = json.load(open(os.path.join(o, "pipeline_tb_results.json")))
print({k: v for k, v in e.items() if k not in ("per_scenario", "by_family")})
print(pd.DataFrame(e["per_scenario"]).T.to_string())
print({k: p.get(k) for k in ("incidents", "co_occurrence_links_unique", "offline_checks", "detect_to_query_s",
                             "detect_to_full_context_s", "w2_target_p95_lt_5s", "pipeline_latency_ms")})
EOF
  ok "demo results and dashboard: $OUT  (xdg-open $OUT/dashboard.html)"
}

case "$ACTION" in start) start ;; stop) stop ;; *) usage ;; esac
