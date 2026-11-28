#!/usr/bin/env bash
# Run a scenario plan until N runs have COMPLETED (all scenarios executed). A run that stops because the UE lost its
# data link is kept (with its evidence) but not counted, and another run is started - up to N+3 attempts.
# Usage: scripts/run_plans.sh PLAN PREFIX N [START_INDEX] [extra scenario_runner args]
#   e.g. scripts/run_plans.sh w14 w14-run 2 5            -> w14-run05, w14-run06 (more if one fails)
#        scripts/run_plans.sh w15 w15-run 3 1
source "$(dirname "$0")/lib.sh"
PLAN="$1"; PREFIX="$2"; N="$3"; I="${4:-1}"; shift 4 2>/dev/null || shift $#
done_runs=0; attempts=0; PY="$VENV/bin/python"
while [ "$done_runs" -lt "$N" ] && [ "$attempts" -lt $((N + 3)) ]; do
  ID=$(printf "%s%02d" "$PREFIX" "$I"); I=$((I + 1)); attempts=$((attempts + 1))
  say "Run $ID (attempt $attempts, $done_runs/$N complete so far)"
  if "$HERE/tb_up.sh" "$ID" && sleep 30 && "$HERE/tb_status.sh"; then
    "$PY" "$TB/code/tb/scenarios/scenario_runner.py" --plan "$PLAN" --seed "$I" "$@" || warn "$ID: scenario runner stopped with an error"
  else
    warn "$ID: testbed did not pass its checks"
  fi
  "$HERE/tb_down.sh" || true
  R="$DATA/$ID"
  if [ -f "$R/ground_truth.jsonl" ] && ! grep -q '"error"' "$R/plan.jsonl" 2>/dev/null; then
    done_runs=$((done_runs + 1)); ok "$ID complete ($(wc -l < "$R/ground_truth.jsonl") scenarios)"
    echo "$ID" >> "$DATA/${PREFIX}_complete.txt"
  else
    warn "$ID incomplete - kept for diagnosis, not counted"; echo "$ID" >> "$DATA/${PREFIX}_incomplete.txt"
  fi
done
ok "$done_runs of $N runs complete after $attempts attempts. Complete: $(tr '\n' ' ' < "$DATA/${PREFIX}_complete.txt" 2>/dev/null)"
