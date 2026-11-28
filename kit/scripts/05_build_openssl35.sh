#!/usr/bin/env bash
# Step 5 - OpenSSL 3.5 in /opt/openssl35 (separate from the system OpenSSL 3.0) for ML-KEM hybrid TLS (W14 PQC scenarios).
source "$(dirname "$0")/lib.sh"

if [ -x "$OPENSSL35/bin/openssl" ]; then ok "already installed: $("$OPENSSL35/bin/openssl" version)"; else
say "Download and build OpenSSL $OPENSSL35_VERSION (about 5 min)"
cd "$SRC"
wget -nc "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL35_VERSION}/openssl-${OPENSSL35_VERSION}.tar.gz"
tar xzf "openssl-${OPENSSL35_VERSION}.tar.gz"; cd "openssl-${OPENSSL35_VERSION}"
./Configure --prefix="$OPENSSL35" --libdir=lib -Wl,-rpath,"$OPENSSL35/lib" no-docs
make -j"$(nproc)"; sudo make install_sw install_ssldirs      # install_ssldirs adds ssl/openssl.cnf
"$OPENSSL35/bin/openssl" version
echo "openssl35 $OPENSSL35_VERSION" >> "$TB/versions.txt"
fi
# earlier kit versions ran only install_sw, which leaves out ssl/openssl.cnf ("openssl req" then fails)
if [ ! -f "$OPENSSL35/ssl/openssl.cnf" ]; then
  sudo mkdir -p "$OPENSSL35/ssl"
  sudo cp "$SRC/openssl-${OPENSSL35_VERSION}/apps/openssl.cnf" "$OPENSSL35/ssl/openssl.cnf" && ok "added $OPENSSL35/ssl/openssl.cnf"
fi
"$OPENSSL35/bin/openssl" list -kem-algorithms | grep -i mlkem || die "ML-KEM missing"

say "Lab certificate for the PQC endpoints"
mkdir -p "$TB/pqc"; cd "$TB/pqc"
[ -f cert.pem ] && [ -f key.pem ] && { ok "certificate already in $TB/pqc"; exit 0; }
"$OPENSSL35/bin/openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -keyout key.pem -out cert.pem -subj "/CN=pqc-endpoint-1.mbp.lab"
ok "OpenSSL 3.5 ready. Next: scripts/06_opencti_up.sh"
