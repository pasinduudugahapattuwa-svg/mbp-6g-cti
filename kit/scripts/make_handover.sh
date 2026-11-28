#!/usr/bin/env bash
# W16 handover package: code, models, results, reports, OpenCTI dashboard export and environment record in one Git
# repository, plus a .tgz of it. Secrets (OpenCTI token, passwords) are checked for and never committed.
#
#   make_handover.sh [HANDOVER_DIR] [REPORTS_DIR] [--with-data]
#     HANDOVER_DIR  default ~/mbp_handover
#     REPORTS_DIR   folder holding the reports (.docx/.pdf) and the OpenCTI dashboard export (default ~/mbp_reports)
#     --with-data   also archive the raw run folders (~/mbp_tb/data) into a separate .tgz (large)
# Safe to run again: it refreshes the copies and makes a new commit.
source "$(dirname "$0")/lib.sh"
WITH_DATA=0; ARGS=()
for x in "$@"; do [ "$x" = "--with-data" ] && WITH_DATA=1 || ARGS+=("$x"); done
H="${ARGS[0]:-$HOME/mbp_handover}"; REPORTS="${ARGS[1]:-$HOME/mbp_reports}"; STAMP=$(date +%Y%m%d)
PY="$VENV/bin/python"
mkdir -p "$H"/{kit,code,models,results,reports,opencti,environment}

copy_tree() {   # copy_tree SRC DST [pattern-to-drop ...]  (fresh copy each run; no rsync needed)
  local src="$1" dst="$2"; shift 2
  rm -rf "$dst"; mkdir -p "$(dirname "$dst")"; cp -a "$src" "$dst"
  find "$dst" \( -name __pycache__ -o -name '*.pyc' \) -prune -exec rm -rf {} +
  for pat in "$@"; do find "$dst" -name "$pat" -prune -exec rm -rf {} +; done
}

say "Code"
copy_tree "$KIT_DIR" "$H/kit"
for d in mbp_cti_pipeline_v1 mbp_cti_detector_v2; do
  if [ -d "$TB/code/$d" ]; then copy_tree "$TB/code/$d" "$H/code/$d" '*_dataset.csv' '*_dataset.csv.gz'; ok "$d (project datasets left out)"; fi
done

say "Models (trained detectors and their metadata; replay pools stay out)"
copy_tree "$MODELS" "$H/models" '*.csv.gz' '*.parquet'
ls -l "$H/models"

say "Results W11-W16"
copy_tree "$TB/results" "$H/results"
du -sh "$H/results"

say "Reports and runbook (from $REPORTS)"
n=0
for f in "$REPORTS"/*.docx "$REPORTS"/*.pdf; do
  [ -f "$f" ] && cp -p "$f" "$H/reports/" && n=$((n + 1))
done
[ "$n" -gt 0 ] && ok "$n report(s)" || warn "no Word reports found in $REPORTS (copy them into $H/reports and run again)"

say "OpenCTI dashboard export"
n=0
while IFS= read -r -d '' f; do
  grep -qi '"widgets"\|workspace\|dashboard' "$f" && cp -p "$f" "$H/opencti/" && n=$((n + 1))
done < <(find "$REPORTS" -maxdepth 1 -iname '*.json' -newermt "2026-11-26" -print0 2>/dev/null)
[ "$n" -gt 0 ] && ok "$n export file(s)" || warn "no OpenCTI dashboard export (.json) in $REPORTS (Dashboards -> your dashboard -> Export)"

say "Environment record"
{
  echo "# recorded $(date -u +%FT%TZ) on $(hostname)"; uname -a; lsb_release -ds 2>/dev/null || true
  echo; echo "## built sources"; cat "$TB/versions.txt" 2>/dev/null || true
  echo; echo "## OpenCTI"; cat "$TB/opencti_version.txt" 2>/dev/null || true
  echo; echo "## tools"; docker --version 2>/dev/null || true; docker compose version 2>/dev/null || true
  "$OPENSSL35/bin/openssl" version 2>/dev/null || true; tshark --version 2>/dev/null | head -1 || true
  "$PY" --version 2>/dev/null || true
} > "$H/environment/testbed_environment.txt"
"$VENV/bin/pip" freeze > "$H/environment/requirements_ubuntu.txt" 2>/dev/null || true
cp -p "$TRANSFER"/env_windows.json "$H/environment/" 2>/dev/null || cp -p "$TRANSFER"/*/env_windows.json "$H/environment/" 2>/dev/null || true
ok "environment/testbed_environment.txt, requirements_ubuntu.txt"

say "Results summary (for the final report)"
"$PY" - "$H/results" > "$H/RESULTS_SUMMARY.txt" <<'EOF'
import json, os, sys
root = sys.argv[1]
keep = ("incident_eval.json", "pipeline_tb_results.json", "chosen.json", "quantum_live_eval.json", "applied_setting.json")
drop = {"per_run", "failed_checks"}
for d, _, fs in sorted(os.walk(root)):
    rel = os.path.relpath(d, root)
    if os.sep + "A" + os.sep in os.sep + rel + os.sep or os.sep + "B" + os.sep in os.sep + rel + os.sep \
       or os.sep + "C" + os.sep in os.sep + rel + os.sep:
        continue                                        # tuning sweep folders: summarised by the stage CSVs
    for f in sorted(fs):
        if f in keep or ("loro" in f and f.endswith(".json")) or (f.endswith(".json") and "eval" in f):
            try: j = json.load(open(os.path.join(d, f)))
            except Exception as ex: print(f"== {rel}/{f}: unreadable ({ex})"); continue
            if isinstance(j, dict): j = {k: v for k, v in j.items() if k not in drop}
            s = json.dumps(j, default=str)
            print(f"== {rel}/{f}\n{s[:2500]}{' ...' if len(s) > 2500 else ''}\n")
EOF
ok "RESULTS_SUMMARY.txt ($(wc -l < "$H/RESULTS_SUMMARY.txt") lines)"

say "README"
cat > "$H/README.md" <<'EOF'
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
EOF
ok "README.md"

say "Git repository"
cat > "$H/.gitignore" <<'EOF'
.env
*.env
opencti.env
data/
*.csv.gz
*.parquet
*.pcap
*.pcapng
__pycache__/
*.pyc
EOF
while IFS= read -r f; do
  echo "${f#"$H"/}" >> "$H/.gitignore"; warn "larger than 50 MB, kept out of Git (still in the .tgz): ${f#"$H"/}"
done < <(find "$H" -type f -size +50M -not -path "$H/.git/*")

# secret check: no OpenCTI token or password may appear anywhere in the package
mapfile -t SECRETS < <(cat "$TB/opencti.env" "$OPENCTI_DIR/.env" 2>/dev/null \
  | grep -E '^(export )?[A-Za-z0-9_]*(TOKEN|PASSWORD|SECRET|KEY)[A-Za-z0-9_]*=' \
  | sed -E "s/^(export )?[^=]+=//; s/^[\"']//; s/[\"']\$//" | awk 'length($0) >= 8')
leak=0
for s in "${SECRETS[@]}"; do
  grep -rqF -- "$s" "$KIT_DIR/scripts" && continue     # a published default written in the kit itself, not a secret
  if grep -rIlF --exclude-dir=.git -- "$s" "$H"; then leak=1; fi
done
[ "$leak" = 0 ] || die "a secret value appears in the files listed above - remove it, then run again (nothing committed)"
ok "secret check passed (${#SECRETS[@]} values checked)"

( cd "$H" && find . -type f -not -path './.git/*' -not -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256 )
cd "$H"
[ -d .git ] || git init -q -b main
git config user.name >/dev/null 2>&1 || git config user.name "$(whoami)"
git config user.email >/dev/null 2>&1 || git config user.email "$(whoami)@$(hostname)"
git add -A
if git diff --cached --quiet; then ok "no changes since the last commit"
else git commit -q -m "MBP 6G CTI handover $(date +%F): code, models, results W11-W16, reports" && ok "committed: $(git log -1 --format='%h %s')"; fi

say "Archive"
tar czf "$HOME/mbp_handover_$STAMP.tgz" -C "$(dirname "$H")" "$(basename "$H")"
ok "$HOME/mbp_handover_$STAMP.tgz ($(du -h "$HOME/mbp_handover_$STAMP.tgz" | cut -f1))"
if [ "$WITH_DATA" = 1 ]; then
  tar czf "$HOME/mbp_testbed_data_$STAMP.tgz" -C "$TB" --exclude='*.old-*' data
  ok "$HOME/mbp_testbed_data_$STAMP.tgz ($(du -h "$HOME/mbp_testbed_data_$STAMP.tgz" | cut -f1))"
fi
echo "Push to the group repository when it exists:  cd $H && git remote add origin <URL> && git push -u origin main"
