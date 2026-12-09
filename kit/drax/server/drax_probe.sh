#!/usr/bin/env bash
# Step 1 - what does the dRAX testbed expose to this machine?  Read-only: it changes nothing on the testbed.
#   bash drax_probe.sh [DRAX_IP]          (default 192.168.122.100)
# Run it on the machine that will host the CTI pipeline (it must reach the dRAX VM directly).
H=${1:-192.168.122.100}
echo "== 1. reachability of $H"
ping -c 2 -W 2 "$H" >/dev/null && echo "ping ok" || echo "no ping reply (may be blocked; check ports below)"
for p in 22 80 443 6443 31090 31092 30000 4222; do
  timeout 3 bash -c "</dev/tcp/$H/$p" 2>/dev/null && echo "port $p open" || echo "port $p closed"
done
echo "   22=SSH  80/443=dashboard  6443=Kubernetes API  31090=dRAX Databus (Kafka) in Accelleran docs  4222=NATS"

echo "== 2. dRAX Databus (Kafka) metadata: brokers and topics"
command -v kcat >/dev/null || { echo "installing kcat"; sudo apt-get install -y kcat >/dev/null; }
kcat -b "$H:31090" -L -m 5 2>&1 | grep -E "broker|topic" | head -80
echo "   If a broker is listed with a name this machine cannot resolve (e.g. kafka-0.kafka-headless...), Kafka's"
echo "   advertised address is internal: run the sensor on the dRAX VM/host, or ask the admin for the external listener."

echo "== 3. five sample messages from each 5G topic (to map metric names)"
for t in $(kcat -b "$H:31090" -L -m 5 2>/dev/null | sed -n 's/.*topic "\([^"]*\)".*/\1/p' | grep -E '5g|o1|ves' | head -8); do
  echo "--- $t"; kcat -b "$H:31090" -t "$t" -C -o -5 -e -q -m 5 2>/dev/null | cut -c1-600
done
cat <<'TXT'
== 4. if you have SSH to the dRAX VM, run there:
   kubectl get pods -A -o wide
   kubectl get svc -A | grep -Ei 'kafka|nats|dashboard|e2'
   kubectl get pods -A -l drax/role=xapp -o wide
TXT
