#!/bin/bash
# Tek kosuluk duman testi: yigin -> SCEN 1 -> log dilimi
set -u
W=/media/sf_test1/P1_docker/windows/linux_files
cd "$W" || exit 1
LOG="$W/logs/ied_latency.log"
TMP=/tmp/smoke_slice.log

docker-compose down --remove-orphans >/dev/null 2>&1
sleep 3

OFFSET=0
[ -f "$LOG" ] && OFFSET=$(stat -c %s "$LOG")
echo "log offset: $OFFSET"

docker-compose up -d >/dev/null 2>&1
echo "yigin baslatildi, 35s bekleniyor..."
sleep 35

echo "--- konteynerler ---"
docker ps --format '{{.Names}} {{.Status}}'

echo "--- SCEN 1 gonderiliyor ---"
docker exec power_simulator python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'SCEN 1', ('127.0.0.1', 5006))
s.close()
"
sleep 8

tail -c +$((OFFSET + 1)) "$LOG" > "$TMP"

echo "--- power_simulator (son 12) ---"
docker logs --tail 12 power_simulator 2>&1
echo "--- protection_ied (son 8) ---"
docker logs --tail 8 protection_ied 2>&1
echo "--- breaker_ied (son 10) ---"
docker logs --tail 10 breaker_ied 2>&1
echo "--- log dilimi: $(wc -l < "$TMP") satir ---"
grep -E 'PROT_IED: GOOSE TRIP SENT|BREAKER_IED: GOOSE TRIP RECEIVED|GOOSE POS SENT' "$TMP" | head -12
