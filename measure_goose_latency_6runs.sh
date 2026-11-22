#!/bin/bash
# ---------------------------------------------------------------------------
# 6 bagimsiz kosu ile PROT_IED -> BREAKER_IED GOOSE trip gecikmesini olcer.
#
# Her kosu:  docker-compose down  ->  up -d  ->  bekle  ->  SCEN 1 (UDP 5006)
#            ->  log dilimi  ->  down
#
# Ham kanit (kosu basina):
#   logs/goose_latency_6runs/runN_ied_latency.log       (uygulama log dilimi)
#   logs/goose_latency_6runs/runN_protection_stdout.log (docker logs --timestamps)
#   logs/goose_latency_6runs/runN_breaker_stdout.log
# Ozet:
#   logs/goose_latency_6runs/goose_latency_summary.csv
#
# Kullanim (VM icinde, linux_files dizininde):
#   bash measure_goose_latency_6runs.sh
#   RUNS=2 bash measure_goose_latency_6runs.sh      # hizli test
# ---------------------------------------------------------------------------
set -u

W="$(cd "$(dirname "$0")" && pwd)"
cd "$W" || exit 1

RUNS="${RUNS:-6}"
WAIT_BOOT="${WAIT_BOOT:-35}"
WAIT_TRIP="${WAIT_TRIP:-10}"
OUT="$W/logs/goose_latency_6runs"
LOG="$W/logs/ied_latency.log"

mkdir -p "$OUT" "$W/logs"

DC="docker compose"
if ! docker compose version >/dev/null 2>&1; then
  DC="docker-compose"
fi

echo "=============================================================="
echo " GOOSE trip latency olcumu"
echo "   dizin      : $W"
echo "   kosu sayisi: $RUNS"
echo "   compose    : $DC"
echo "=============================================================="

stack_down() {
  $DC down --remove-orphans >/tmp/dc_down.log 2>&1
  if docker ps -q --filter "name=protection_ied" | grep -q .; then
    echo "  !! down sonrasi konteyner hala calisiyor"
    tail -5 /tmp/dc_down.log
    return 1
  fi
  return 0
}

trigger_trip() {
  # power_simulator icindeki UDP dinleyicisine (CONTROL_PORT=5006) senaryo
  # komutu gonderilir: 'SCEN 1' = klavyedeki '1' ile ayni asiri akim senaryosu.
  # docker attach TTY olmadan stdin iletmedigi icin bu yol kullaniliyor.
  docker exec power_simulator python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b'SCEN 1', ('127.0.0.1', 5006))
s.close()
" >/dev/null 2>&1
}

slice_log() {
  # $1 = hedef dosya
  local n=0
  if [ -f "$LOG" ]; then
    n=$(stat -c %s "$LOG" 2>/dev/null || echo 0)
  fi
  tail -c +$((OFFSET + 1)) "$LOG" 2>/dev/null | head -c $((n - OFFSET)) > "$1"
}

for i in $(seq 1 "$RUNS"); do
  echo
  echo "--------------------- RUN $i / $RUNS ---------------------"

  if ! stack_down; then
    echo "  !! RUN $i atlandi (down basarisiz)"; continue
  fi
  sleep 3

  $DC up -d >/dev/null 2>&1
  if [ $? -ne 0 ]; then
    echo "  !! up basarisiz (RUN $i)"; continue
  fi
  echo "  yigin baslatildi, ${WAIT_BOOT}s bekleniyor..."
  sleep "$WAIT_BOOT"

  # log diliminin baslangici: yigin ayakta, henuz trip yok
  OFFSET=0
  [ -f "$LOG" ] && OFFSET=$(stat -c %s "$LOG" 2>/dev/null || echo 0)

  echo "  asiri akim tetigi gonderiliyor (SCEN 1)..."
  trigger_trip
  sleep "$WAIT_TRIP"

  slice_log "$OUT/run${i}_ied_latency.log"
  docker logs --timestamps protection_ied > "$OUT/run${i}_protection_stdout.log" 2>&1
  docker logs --timestamps breaker_ied    > "$OUT/run${i}_breaker_stdout.log"    2>&1

  N=$(wc -l < "$OUT/run${i}_ied_latency.log")
  TRIPPED=$(grep -c "BREAKER_IED: GOOSE TRIP RECEIVED" "$OUT/run${i}_ied_latency.log" 2>/dev/null || true)
  TRIPPED=${TRIPPED:-0}
  SENT=$(grep -c "OVERCURRENT DETECTED IN SV" "$OUT/run${i}_ied_latency.log" 2>/dev/null || true)
  SENT=${SENT:-0}
  echo "  log dilimi: $N satir | PROT trip: $SENT | BREAKER trip: $TRIPPED"

  if [ "$TRIPPED" -eq 0 ] || [ "$SENT" -eq 0 ]; then
    echo "  !! RUN $i trip kaydi eksik"
    docker logs --tail 5 power_simulator 2>&1 | sed 's/^/     power_sim: /'
  fi
done

stack_down >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# Ozet CSV: PROT "OVERCURRENT DETECTED IN SV" -> BREAKER "GOOSE TRIP RECEIVED"
# ---------------------------------------------------------------------------
python3 - "$OUT" <<'PY'
import csv, glob, os, re, sys, datetime, statistics

out = sys.argv[1]
pat = re.compile(r'^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{6})\]\s+(.*)$')

rows = []
for f in sorted(glob.glob(os.path.join(out, 'run*_ied_latency.log'))):
    run = int(re.search(r'run(\d+)', os.path.basename(f)).group(1))
    pending = None
    for line in open(f, encoding='utf-8', errors='ignore'):
        m = pat.match(line.rstrip())
        if not m:
            continue
        ts = datetime.datetime.strptime(m.group(1), '%Y-%m-%d %H:%M:%S.%f')
        msg = m.group(2)
        if 'OVERCURRENT DETECTED IN SV' in msg and 'GOOSE TRIP SENT' in msg:
            pending = ts
        elif 'BREAKER_IED: GOOSE TRIP RECEIVED' in msg and pending is not None:
            d = (ts - pending).total_seconds() * 1000.0
            rows.append((run, pending, ts, d, msg.strip()))
            pending = None

csv_path = os.path.join(out, 'goose_latency_summary.csv')
with open(csv_path, 'w', newline='', encoding='utf-8') as fh:
    w = csv.writer(fh)
    w.writerow(['run', 'prot_sent', 'breaker_recv', 'latency_ms', 'breaker_event'])
    for run, a, b, d, msg in rows:
        w.writerow([run, a.strftime('%Y-%m-%d %H:%M:%S.%f'), b.strftime('%Y-%m-%d %H:%M:%S.%f'),
                    f'{d:.3f}', msg])

print()
print('=== SONUC ===')
for run, a, b, d, msg in rows:
    print(f'  RUN {run}  {a.strftime("%H:%M:%S.%f")[:-3]} -> {d:7.3f} ms')
if rows:
    ds = [r[3] for r in rows]
    print(f'  n={len(ds)}  min={min(ds):.3f}  medyan={statistics.median(ds):.3f}  max={max(ds):.3f} ms')
print('  CSV :', csv_path)
PY

echo
echo "Ham loglar: $OUT"
