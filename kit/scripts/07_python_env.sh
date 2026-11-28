#!/usr/bin/env bash
# Step 7 - Python venv (Ubuntu 24.04 blocks system-wide pip, PEP 668), same package versions as the Windows laptop,
# and the files copied from Windows unpacked into $TB.
# Usage: scripts/07_python_env.sh /path/to/mbp_transfer_to_ubuntu.zip   (or the unzipped folder)
source "$(dirname "$0")/lib.sh"
SRC_T="${1:-}"

say "Unpack the transfer package from Windows"
if [ -n "$SRC_T" ]; then
  if [ -f "$SRC_T" ]; then
    command -v unzip >/dev/null || sudo apt-get install -y unzip
    unzip -oq "$SRC_T" -d "$TB/_t"; SRC_T="$(find "$TB/_t" -maxdepth 2 -name env_windows.json -printf '%h\n' | head -1)"
  fi
  [ -f "$SRC_T/env_windows.json" ] || die "env_windows.json not found in $SRC_T (run windows/export_from_windows.py)"
  rsync -a "$SRC_T"/ "$TRANSFER"/ 2>/dev/null || cp -r "$SRC_T"/. "$TRANSFER"/
fi
[ -f "$TRANSFER/env_windows.json" ] || die "Copy the transfer package first: $0 /path/to/mbp_transfer_to_ubuntu.zip"
[ -d "$TRANSFER/datasets" ] || die "datasets/ missing in transfer package"
say "Check file integrity (sha256 written on Windows)"
(cd "$TRANSFER" && sha256sum -c --quiet sha256sums.txt) && ok "all files match the Windows copies" \
  || die "a file differs from the Windows copy: copy it again"

say "Virtual environment $VENV"
[ -d "$VENV" ] || python3 -m venv "$VENV"
"$VENV/bin/pip" install -q --upgrade pip wheel
# Same versions as on Windows so the exported model loads and the numbers match. Python minor versions may differ.
REQ=$(jq -r '.packages | to_entries[] | select(.value != null) | "\(.key)==\(.value)"' "$TRANSFER/env_windows.json")
echo "$REQ"
# shellcheck disable=SC2086
"$VENV/bin/pip" install $REQ || {
  warn "exact Windows versions not installable for this Python; installing latest and RETRAINING the quantum model on Ubuntu"
  "$VENV/bin/pip" install numpy pandas scikit-learn scipy matplotlib stix2 joblib
  touch "$STATE/retrain_quantum"
}
"$VENV/bin/pip" install -q requests jupyter pyarrow   # pyarrow: pandas 3 string columns inside the Windows model file
if [ -f "$TB/opencti_version.txt" ]; then
  V=$(cat "$TB/opencti_version.txt"); "$VENV/bin/pip" install -q "pycti==$V" || warn "pycti==$V not on PyPI; install the closest: pip install 'pycti==${V%.*}.*'"
fi

say "Code in place"
mkdir -p "$TB/code"
cp -r "$TRANSFER/packages/mbp_cti_pipeline_v1" "$TB/code/"
[ -d "$TRANSFER/packages/mbp_cti_detector_v2" ] && cp -r "$TRANSFER/packages/mbp_cti_detector_v2" "$TB/code/"
cp -r "$KIT_DIR/tb" "$TB/code/"
mkdir -p "$MODELS"; cp -n "$TRANSFER"/models/* "$MODELS"/ 2>/dev/null || true

say "Offline reproduction of Week 11 on Ubuntu (same as the Windows run)"
cd "$TB/code/mbp_cti_pipeline_v1"
"$VENV/bin/python" offline_checks.py reference_results/cti_dataset_v1_3_bundle.json | tail -14
echo "To rerun the full W11 notebook here: source $VENV/bin/activate; MBP_QDATA=$TRANSFER/datasets jupyter notebook MBP_AI_CTI_Pipeline_W11.ipynb"
ok "Python environment ready: source $VENV/bin/activate"
ok "Next: scripts/tb_up.sh  (start the testbed)"
