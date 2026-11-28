#!/usr/bin/env bash
# Step 3 - build srsUE (srsRAN 4G) with ZeroMQ. 10-20 min.
source "$(dirname "$0")/lib.sh"

say "Clone srsRAN 4G ($SRSRAN_4G_REF)"
[ -d "$SRSRAN_4G/.git" ] || git clone https://github.com/srsran/srsRAN_4G.git "$SRSRAN_4G"
git -C "$SRSRAN_4G" fetch --all --tags
git -C "$SRSRAN_4G" checkout "$SRSRAN_4G_REF"

say "Configure"
mkdir -p "$SRSRAN_4G/build"; cd "$SRSRAN_4G/build"
# Ubuntu 24.04 ships gcc 13: it reports array-bounds warnings in srsRAN 4G code that older gcc did not, and srsRAN 4G
# adds -Werror itself, so turn that off (ENABLE_WERROR) and also downgrade the two warnings gcc 13 raises.
W="-Wno-error=array-bounds -Wno-error=stringop-overflow -Wno-error=stringop-overread"
cmake ../ -DCMAKE_BUILD_TYPE=Release -DENABLE_WERROR=OFF -DCMAKE_C_FLAGS="$W" -DCMAKE_CXX_FLAGS="$W"
grep -qi 'zeromq' CMakeCache.txt || die "ZeroMQ not found by cmake (install libzmq3-dev)"

say "Build srsUE"
make -j"$(nproc)" srsue
[ -x srsue/src/srsue ] || die "srsue binary missing"
record_version srsRAN_4G "$SRSRAN_4G"
ok "srsUE built: $SRSRAN_4G/build/srsue/src/srsue   Next: scripts/04_get_core_and_ric.sh"
