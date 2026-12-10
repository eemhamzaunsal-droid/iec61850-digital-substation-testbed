#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/run_stage1.py - Stage 1 campaign driver.

Ensures the long-lived attacker container exists (VLAN10, MAC
02:42:09:10:00:01), then runs the existing three GOOSE spoof vectors N times
each through run_campaign.py, and finally calls analyze.py.

Kullanim:
  python3 range/run_stage1.py --trials 10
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
ANALYZE = os.path.join(HERE, "analyze.py")
SCEN_DIR = os.path.join(HERE, "scenarios")

ATTACKER = "range_attacker"
ATTACKER_IMAGE = "linux_files_protection_ied"
ATTACKER_NET = "linux_files_process_bus_net"
ATTACKER_IP = "10.10.10.217"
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
    if p.returncode != 0 or p.stdout.strip() != "true":
        return False
    m = sh(["docker", "exec", ATTACKER, "cat",
            "/sys/class/net/eth0/address"], check=False).stdout.strip()
    return m.lower() == ATTACKER_MAC


def ensure_attacker():
    if attacker_running():
        print("[attacker] zaten calisiyor (MAC=%s IP=%s)" % (ATTACKER_MAC, ATTACKER_IP))
        return
    sh(["docker", "rm", "-f", ATTACKER], check=False)
    cmd = [
        "docker", "run", "-d", "--name", ATTACKER,
        "--network", ATTACKER_NET, "--ip", ATTACKER_IP,
        "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        "-v", os.path.join(PROJECT_ROOT, "logs") + ":/app/logs",
        "--entrypoint", "sh", ATTACKER_IMAGE,
        "-c", "ip link set eth0 address %s; sleep infinity" % ATTACKER_MAC,
    ]
    print("[attacker] baslatiliyor: %s" % " ".join(cmd))
    sh(cmd)
    time.sleep(1.0)
    if not attacker_running():
        raise RuntimeError("attacker konteyneri baslatilamadi")
    print("[attacker] hazir")


def main():
    ap = argparse.ArgumentParser(description="Stage 1 campaign")
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--scenarios",
                    default="stage1_trip,stage1_bfp,stage1_ctrl")
    ap.add_argument("--start-trial", type=int, default=1)
    args = ap.parse_args()

    names = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    ensure_attacker()

    failures = []
    t_all = time.time()
    for name in names:
        scen = os.path.join(SCEN_DIR, name + ".json")
        if not os.path.isfile(scen):
            print("[HATA] senaryo yok: %s" % scen)
            failures.append(name)
            continue
        last = args.start_trial + args.trials - 1
        for trial in range(args.start_trial, last + 1):
            print("\n### %s trial %d (1..%d) ###" % (name, trial, last))
            t0 = time.time()
            p = subprocess.run(
                [sys.executable, RUN_CAMPAIGN, "--scenario", scen,
                 "--trial", str(trial)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                universal_newlines=True)
            dt = time.time() - t0
            tail = (p.stdout or "").strip().splitlines()[-2:]
            print("  rc=%d  %.1fs  | %s" % (p.returncode, dt, " | ".join(tail)))
            if p.returncode != 0:
                failures.append("%s_t%d" % (name, trial))

    print("\n=== kampanya bitti: %.1f dk, hata=%d ==="
          % ((time.time() - t_all) / 60.0, len(failures)))
    if failures:
        print("hatali kosular: %s" % ", ".join(failures))

    out = os.path.join(PROJECT_ROOT, "runs", "_summary", "stage1.csv")
    subprocess.run([sys.executable, ANALYZE,
                    "--runs-dir", os.path.join(PROJECT_ROOT, "runs"),
                    "--glob", "stage1_*", "--out", out])
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
