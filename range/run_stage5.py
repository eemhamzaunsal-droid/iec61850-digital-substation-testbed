#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/run_stage5.py - Stage 5 campaign driver (vectors 2, 4, 5, 6).

Runs each Stage 5 scenario N times through run_campaign.py, then analyzes all
stage5_* runs and writes a summary CSV.

Usage:
  python3 range/run_stage5.py --trials 5
  python3 range/run_stage5.py --scenarios stage5_fault_control --trials 2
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
ANALYZE = os.path.join(HERE, "analyze_stage5.py")
SCEN_DIR = os.path.join(HERE, "scenarios")

ATTACKER = "range_attacker"
ATTACKER_PB_NET = "linux_files_process_bus_net"
ATTACKER_PB_IP = "10.10.10.217"
ATTACKER_SB_NET = "linux_files_station_bus_net"
ATTACKER_SB_IP = "10.10.20.217"
ATTACKER_MAC = "02:42:09:10:00:01"
BINARIES = ("/app/goose_attacker", "/app/sv_attacker", "/app/mms_attacker",
            "/app/goose_replay", "/app/dos_flood", "/app/mms_read")

DEFAULT_SCENARIOS = [
    "stage5_fault_control",
    "stage5_goose_replay",
    "stage5_stnum_suppress",
    "stage5_sv_mask",
    "stage5_mms_pos_open",
    "stage5_mms_9999",
    "stage5_dos_goose",
    "stage5_dos_mms",
]


def sh(cmd, check=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True)
    if check and p.returncode != 0:
        raise RuntimeError("komut basarisiz: %s\n%s" % (" ".join(cmd), p.stdout))
    return p


def ensure_env():
    p = sh(["docker", "inspect", "-f", "{{.State.Running}}", ATTACKER], check=False)
    if p.returncode != 0 or p.stdout.strip() != "true":
        raise RuntimeError("%s calismiyor" % ATTACKER)
    p = sh(["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", ATTACKER])
    nets = p.stdout
    if ATTACKER_PB_NET not in nets:
        sh(["docker", "network", "connect", ATTACKER_PB_NET, ATTACKER, "--ip", ATTACKER_PB_IP], check=False)
    if ATTACKER_SB_NET not in nets:
        sh(["docker", "network", "connect", ATTACKER_SB_NET, ATTACKER, "--ip", ATTACKER_SB_IP], check=False)
    for b in BINARIES:
        p = sh(["docker", "exec", ATTACKER, "test", "-x", b], check=False)
        if p.returncode != 0:
            raise RuntimeError("eksik ikili: %s (once make attacker)" % b)


def reset_stack():
    """Restart the stateful containers so every run starts from a known state.

    power_simulator : default normal load, CB1 closed
    breaker_ied     : CB1 closed, trip latch cleared
    protection_ied  : tripActive cleared, fault counter reset
    """
    sh(["docker", "restart", "power_simulator", "breaker_ied", "protection_ied"],
       check=False)
    time.sleep(7.0)


def main():
    ap = argparse.ArgumentParser(description="Stage 5 campaign")
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--scenarios", default=",".join(DEFAULT_SCENARIOS))
    ap.add_argument("--start-trial", type=int, default=1)
    args = ap.parse_args()

    ensure_env()
    names = [s.strip() for s in args.scenarios.split(",") if s.strip()]

    failures = []
    t_all = time.time()
    for name in names:
        scen = os.path.join(SCEN_DIR, name + ".json")
        if not os.path.isfile(scen):
            print("[HATA] senaryo yok: %s" % scen)
            failures.append(name)
            continue
        for trial in range(args.start_trial, args.start_trial + args.trials):
            print("\n### %s trial %d ###" % (name, trial))
            reset_stack()
            t0 = time.time()
            p = subprocess.run(
                [sys.executable, RUN_CAMPAIGN, "--scenario", scen, "--trial", str(trial)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            dt = time.time() - t0
            tail = (p.stdout or "").strip().splitlines()[-2:]
            print("  rc=%d %.1fs | %s" % (p.returncode, dt, " | ".join(tail)))
            if p.returncode != 0:
                failures.append("%s_t%d" % (name, trial))

    print("\n=== kampanya bitti: %.1f dk, hata=%d ===" % ((time.time() - t_all) / 60.0, len(failures)))
    if failures:
        print("hatali kosular: %s" % ", ".join(failures))

    out = os.path.join(PROJECT_ROOT, "runs", "_summary", "stage5.csv")
    subprocess.run([sys.executable, ANALYZE, "--runs-dir", os.path.join(PROJECT_ROOT, "runs"),
                    "--glob", "stage5_*", "--out", out])
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
