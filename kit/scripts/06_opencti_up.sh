#!/usr/bin/env bash
# Step 6 - OpenCTI (the W5 baseline platform) in Docker on the same host. First start takes 5-10 min.
source "$(dirname "$0")/lib.sh"

say "OpenCTI docker repository"
[ -d "$OPENCTI_DIR/.git" ] || git clone https://github.com/OpenCTI-Platform/docker.git "$OPENCTI_DIR"
cd "$OPENCTI_DIR"

if [ ! -f .env ] && [ -n "$(docker compose ps -a -q 2>/dev/null)" ]; then
  warn "OpenCTI containers exist but there is no .env (started without credentials): removing them and their volumes"
  docker compose down -v
fi
if [ ! -f .env ]; then
  say "Create .env (secrets generated here; kept only on this host)"
  u() { cat /proc/sys/kernel/random/uuid; }
  cat > .env <<EOF
OPENCTI_ADMIN_EMAIL=admin@opencti.io
OPENCTI_ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -d '/+=')
OPENCTI_ADMIN_TOKEN=$(uuidgen)
OPENCTI_HOST=localhost
OPENCTI_PORT=8080
OPENCTI_EXTERNAL_SCHEME=http
OPENCTI_BASE_URL=http://localhost:8080
OPENCTI_HEALTHCHECK_ACCESS_KEY=$(u)
OPENCTI_ENCRYPTION_KEY=$(openssl rand -base64 32)
MINIO_ROOT_USER=$(u)
MINIO_ROOT_PASSWORD=$(u)
RABBITMQ_DEFAULT_USER=opencti
RABBITMQ_DEFAULT_PASS=$(openssl rand -base64 18 | tr -d '/+=')
SMTP_HOSTNAME=localhost
OPENSEARCH_ADMIN_PASSWORD=changeme
ELASTIC_MEMORY_SIZE=$ELASTIC_MEMORY_SIZE
XTM_COMPOSER_ID=$(u)
COMPOSE_PROJECT_NAME=xtm
CONNECTOR_EXPORT_FILE_STIX_ID=$(u)
CONNECTOR_EXPORT_FILE_CSV_ID=$(u)
CONNECTOR_EXPORT_FILE_TXT_ID=$(u)
CONNECTOR_IMPORT_FILE_STIX_ID=$(u)
CONNECTOR_IMPORT_DOCUMENT_ID=$(u)
CONNECTOR_IMPORT_FILE_YARA_ID=$(u)
CONNECTOR_IMPORT_EXTERNAL_REFERENCE_ID=$(u)
CONNECTOR_ANALYSIS_ID=$(u)
CONNECTOR_OPENCTI_ID=$(u)
CONNECTOR_MITRE_ID=$(u)
EOF
  chmod 600 .env
fi
# Newer checkouts of the OpenCTI compose file use more variables (e.g. XTM One: XTM_ONE_*, PLATFORM_REGISTRATION_TOKEN).
# Any variable the compose file uses but .env lacks is added here with a generated value, and listed.
for v in $(grep -oE '\$\{[A-Z0-9_]+' docker-compose.yml | tr -d '${' | sort -u); do
  grep -q "^$v=" .env && continue
  case "$v" in
    *PASSWORD*|*PASS|*SECRET*|*_KEY|*ENCRYPTION*) val=$(openssl rand -base64 24 | tr -d '/+=') ;;
    *TOKEN*|*_ID)  val=$(cat /proc/sys/kernel/random/uuid) ;;
    *EMAIL*)       val=admin@opencti.io ;;
    *SCHEME*)      val=http ;;
    *HOST*|*HOSTNAME*) val=localhost ;;
    *USER*)        val=opencti ;;
    *MEMORY*)      val=$ELASTIC_MEMORY_SIZE ;;
    *PORT*)        val=$(python3 -c 'import socket;s=socket.socket();s.bind(("",0));print(s.getsockname()[1])') ;;
    *)             val=$(cat /proc/sys/kernel/random/uuid) ;;
  esac
  echo "$v=$val" >> .env; warn "added $v to .env (generated value)"
done
chmod 600 .env

say "Start OpenCTI"
docker compose up -d
TOKEN=$(grep '^OPENCTI_ADMIN_TOKEN=' .env | cut -d= -f2)
wait_for "OpenCTI GraphQL answering on $OPENCTI_URL" 900 \
  curl -sf -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
       -d '{"query":"{ about { version } }"}' "$OPENCTI_URL/graphql"
VER=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
       -d '{"query":"{ about { version } }"}' "$OPENCTI_URL/graphql" | jq -r .data.about.version)
echo "$VER" > "$TB/opencti_version.txt"; echo "opencti $VER" >> "$TB/versions.txt"
printf 'export OPENCTI_URL=%s\nexport OPENCTI_TOKEN=%s\n' "$OPENCTI_URL" "$TOKEN" > "$TB/opencti.env"; chmod 600 "$TB/opencti.env"
ok "OpenCTI $VER up at $OPENCTI_URL (login: admin@opencti.io, password in $OPENCTI_DIR/.env)"
ok "Token saved to $TB/opencti.env. Next: scripts/07_python_env.sh"
