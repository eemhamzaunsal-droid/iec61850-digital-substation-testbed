#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/run_stage2.py - Stage 2 campaign driver.

Stage 2 vektorlerini N kez calistirir:
  * stage2_sv_trip          : sahte yuksek-akim SV -> yanlis trip
  * stage2_mms_low          : MMS ile esik dusurme -> yanlis trip
  * stage2_mms_bypass       : MMS ile esik yukseltme + 400A SV -> trip yok

Ayrica varsayilan olarak 1 kez pozitif kontrol calistirir:
  * stage2_sv_trip_400a_control : esik 300A iken 400A SV -> trip OLMALI

Kullanim:
  python3 range/run_stage2.py --trials 10
  python3 range/run_stage2.py --trials 10 --skip-control
"""
from __future__ import print_function

import argparse
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(HERE)
RUN_CAMPAIGN = os.path.join(HERE, "run_campaign.py")
ANALYZE = os.path.join(HERE, "analyze_stage2.py")
SCEN_DIR = os.path.join(HERE, "scenarios")

ATTACKER = "range_attacker"
ATTACKER_STATION_NET = "linux_files_station_bus_net"
ATTACKER_STATION_IP = "10.10.20.217"
ATTACKER_MAC = "02:42:09:10:00:01"


def sh(cmd, check=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True)
    if check and p.returncode != 0:
        raise RuntimeError("komut basarisiz: %s\n%s" % (" ".join(cmd), p.stdout))
    return p


def attacker_running():
    p = sh(["docker", "inspect", "-f", "{{.State.Running}}", ATTACKER],
           check=False)
    return p.returncode == 0 and p.stdout.strip() == "true"


def ensure_station_bus():
    p = sh(["docker", "inspect", "-f",
            "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}",
            ATTACKER], check=False)
    nets = p.stdout.strip() if p.returncode == 0 else ""
    print("[attacker] aglar: %s" % nets)
    if ATTACKER_STATION_NET + "=" + ATTACKER_STATION_IP in nets:
        print("[attacker] istasyon barasi zaten bagli (%s)" % ATTACKER_STATION_IP)
        return
    print("[attacker] istasyon barasina baglaniyor: %s %s"
          % (ATTACKER_STATION_NET, ATTACKER_STATION_IP))
    sh(["docker", "network", "connect", ATTACKER_STATION_NET, ATTACKER,
        "--ip", ATTACKER_STATION_IP], check=False)
    p = sh(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}",
            ATTACKER])
    print("[attacker] aglar (sonra): %s" % p.stdout.strip())


def ensure_binaries():
    for b in ("/app/sv_attacker", "/app/mms_attacker"):
        p = sh(["docker", "exec", ATTACKER, "test", "-x", b], check=False)
        if p.returncode != 0:
            raise RuntimeError(
                "%s bulunamadi. Once attacker ikililerini derle." % b)
    print("[attacker] sv_attacker ve mms_attacker hazir")


def run_one(scen_name, trial):
    scen = os.path.join(SCEN_DIR, scen_name + ".json")
    if not os.path.isfile(scen):
        raise RuntimeError("senaryo yok: %s" % scen)
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, RUN_CAMPAIGN, "--scenario", scen,
         "--trial", str(trial)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        universal_newlines=True)
    dt = time.time() - t0
    tail = (p.stdout or "").strip().splitlines()[-2:]
    print("  rc=%d  %.1fs  | %s" % (p.returncode, dt, " | ".join(tail)))
    return p.returncode == 0


def main():
    ap = argparse.ArgumentParser(description="Stage 2 campaign")
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--scenarios",
                    default="stage2_sv_trip,stage2_mms_low,stage2_mms_bypass")
    ap.add_argument("--control-scenario", default="stage2_sv_trip_400a_control")
    ap.add_argument("--control-trials", type=int, default=1)
    ap.add_argument("--skip-control", action="store_true")
    ap.add_argument("--start-trial", type=int, default=1)
    args = ap.parse_args()

    if not attacker_running():
        raise RuntimeError("%s calismiyor. Once Stage 1 attacker konteynerini baslat."
                           % ATTACKER)
    ensure_station_bus()
    ensure_binaries()

    names = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    failures = []
    t_all = time.time()

    for name in names:
        last = args.start_trial + args.trials - 1
        for trial in range(args.start_trial, last + 1):
            print("\n### %s trial %d (1..%d) ###" % (name, trial, last))
            try:
                ok = run_one(name, trial)
            except Exception as e:
                print("  [HATA] %s" % e)
                ok = False
            if not ok:
                failures.append("%s_t%d" % (name, trial))

    if not args.skip_control:
        for trial in range(1, args.control_trials + 1):
            print("\n### %s trial %d (kontrol) ###"
                  % (args.control_scenario, trial))
            try:
                ok = run_one(args.control_scenario, trial)
            except Exception as e:
                print("  [HATA] %s" % e)
                ok = False
            if not ok:
                failures.append("%s_t%d" % (args.control_scenario, trial))

    print("\n=== kampanya bitti: %.1f dk, hata=%d ==="
          % ((time.time() - t_all) / 60.0, len(failures)))
    if failures:
        print("hatali kosular: %s" % ", ".join(failures))

    out = os.path.join(PROJECT_ROOT, "runs", "_summary", "stage2.csv")
    subprocess.run([sys.executable, ANALYZE,
                    "--runs-dir", os.path.join(PROJECT_ROOT, "runs"),
                    "--glob", "stage2_*", "--out", out])
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
