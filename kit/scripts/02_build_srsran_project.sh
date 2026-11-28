#!/usr/bin/env bash
# Step 2 - build the srsRAN Project gNB with ZeroMQ (virtual radio) and the E2 agent. 15-30 min on an i9.
source "$(dirname "$0")/lib.sh"

say "Clone srsRAN Project ($SRSRAN_PROJECT_REF)"
[ -d "$SRSRAN_PROJECT/.git" ] || git clone https://github.com/srsran/srsRAN_Project.git "$SRSRAN_PROJECT"
git -C "$SRSRAN_PROJECT" fetch --all --tags
git -C "$SRSRAN_PROJECT" checkout "$SRSRAN_PROJECT_REF"

say "Configure with ZeroMQ"
mkdir -p "$SRSRAN_PROJECT/build"; cd "$SRSRAN_PROJECT/build"
cmake ../ -DENABLE_EXPORT=ON -DENABLE_ZEROMQ=ON -DCMAKE_BUILD_TYPE=Release
grep -q 'ENABLE_ZEROMQ:BOOL=ON' CMakeCache.txt || die "ZeroMQ not enabled (is libzmq3-dev installed?)"

say "Build (make -j$(nproc))"
make -j"$(nproc)" gnb
[ -x apps/gnb/gnb ] || die "gnb binary missing"
record_version srsRAN_Project "$SRSRAN_PROJECT"
ok "gNB built: $SRSRAN_PROJECT/build/apps/gnb/gnb   Next: scripts/03_build_srsran_4g.sh"
echo "Optional unit tests (long): cd $SRSRAN_PROJECT/build && make -j\$(nproc) && make test -j\$(nproc)"
