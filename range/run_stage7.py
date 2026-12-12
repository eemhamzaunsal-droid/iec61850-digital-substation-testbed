#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/run_stage7.py - live IDS benchmark.

For each scenario: reset the stack, start a capture window, run the campaign
scenario, and record every IDS alert emitted during that window together with
the campaign timeline. Alerts are captured from `docker logs -t ids_sensor`
because that log is the authoritative record of what the sensor decided.

Ground truth for latency comes from events.jsonl (attack_start), never from the
sensor's own burst heuristic. Both numbers are reported:

  attack_to_alert_ms   first alert after attack_start minus attack_start
  burst_to_alert_ms    the sensor's own burst-relative figure

Usage:
  python3 range/run_stage7.py --trials 10
  python3 range/run_stage7.py --trials 3 --scenarios stage1_trip,stage5_dos_mms
"""
from __future__ import print_function

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(HERE)
RUN_CAMPAIGN = os.path.join(HERE, "run_campaign.py")
SCEN_DIR = os.path.join(HERE, "scenarios")
OUT_DIR = os.path.join(PROJECT_ROOT, "runs", "_stage7")

DEFAULT_SCENARIOS = [
    "normal_idle",
    "stage1_trip",
    "stage1_bfp",
    "stage1_ctrl",
    "stage2_sv_trip",
    "stage2_mms_low",
    "stage2_mms_bypass",
    "stage5_goose_replay",
    "stage5_stnum_suppress",
    "stage5_sv_mask",
    "stage5_mms_9999",
    "stage5_mms_pos_open",
    "stage5_dos_goose",
    "stage5_dos_mms",
]

ALERT_RE = re.compile(
    r"^(?P<ts>\S+Z)\s+\[ALERT\]\s+(?P<rule>\S+)\s+vector=(?P<vector>\S+)\s+"
    r"score=(?P<score>[\d.]+)\s+burst=(?P<burst>[\d.]+)ms\s+proc=(?P<proc>[\d.]+)ms\s+"
    r"src=(?P<src>\S+)\s+appid=(?P<appid>\S+)"
)


EXPECTED = {
    "stage1_trip": {"vector": "1", "rule": "ml_model"},
    "stage1_bfp": {"vector": "1", "rule": "ml_model"},
    "stage1_ctrl": {"vector": "1", "rule": "ml_model"},
    "stage2_sv_trip": {"vector": "3", "rule": "ml_model"},
    "stage2_mms_low": {"vector": "5", "rule": "mms_write_tamper"},
    "stage2_mms_bypass": {"vector": "5", "rule": "mms_write_tamper"},
    "stage5_goose_replay": {"vector": "2", "rule": "stnum_replay"},
    "stage5_stnum_suppress": {"vector": "2", "rule": None},
    "stage5_sv_mask": {"vector": "4", "rule": None},
    "stage5_mms_9999": {"vector": "5", "rule": "mms_write_tamper"},
    "stage5_mms_pos_open": {"vector": "5", "rule": "mms_write_tamper"},
    "stage5_dos_goose": {"vector": "6", "rule": None},
    "stage5_dos_mms": {"vector": "6", "rule": "mms_flood"},
}


def sh(cmd, check=True):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True)
    if check and p.returncode != 0:
        raise RuntimeError("komut basarisiz: %s\n%s" % (" ".join(cmd), p.stdout))
    return p


def reset_stack():
    """Restart the stateful containers so every run starts from a known state."""
    sh(["docker", "restart", "power_simulator", "breaker_ied", "protection_ied"],
       check=False)
    time.sleep(7.0)


def alert_log_lines():
    p = sh(["docker", "logs", "-t", "ids_sensor"], check=False)
    return (p.stdout or "").splitlines()


def run_once(scenario, trial, out_dir):
    scen_path = os.path.join(SCEN_DIR, scenario + ".json")
    if not os.path.isfile(scen_path):
        raise RuntimeError("senaryo yok: " + scen_path)

    reset_stack()

    # Run the campaign first, then read the alert log. Reading after the fact
    # avoids interleaving docker log streams with the scenario timeline.
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, RUN_CAMPAIGN, "--scenario", scen_path, "--trial", str(trial)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    dt = time.time() - t0

    lines = alert_log_lines()
    run_id = None
    for line in (p.stdout or "").splitlines():
        if line.startswith("run_id   :"):
            run_id = line.split(":", 1)[1].strip()
    if run_id is None:
        raise RuntimeError("run_id bulunamadi\n" + (p.stdout or "")[-800:])

    run_dir = os.path.join(PROJECT_ROOT, "runs", run_id)
    events = []
    with open(os.path.join(run_dir, "events.jsonl")) as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))

    # The authoritative attack window is the phase labelled other than NORMAL.
    # exec actions also emit attack_start/attack_end, but those bracket a single
    # command (and a backgrounded tool returns immediately), so they are only a
    # fallback.
    attack_start_ns = None
    attack_end_ns = None
    run_start_ns = None
    run_end_ns = None
    for e in events:
        k = e.get("kind")
        if k == "run_start":
            run_start_ns = e.get("t_ns")
        elif k == "run_end":
            run_end_ns = e.get("t_ns")
        elif k == "phase_start" and str(e.get("label", "NORMAL")).upper() != "NORMAL":
            if attack_start_ns is None:
                attack_start_ns = e.get("t_ns")
        elif k == "phase_end" and str(e.get("label", "NORMAL")).upper() != "NORMAL":
            attack_end_ns = e.get("t_ns")
    if attack_start_ns is None:
        for e in events:
            if e.get("kind") == "attack_start":
                attack_start_ns = e.get("t_ns")
                break
    if attack_end_ns is None:
        for e in events:
            if e.get("kind") == "attack_end":
                attack_end_ns = e.get("t_ns")

    # First ATTACK-labelled frame from the ground truth, if any. This is the
    # cleanest paper metric: first malicious packet on the wire -> alert.
    first_attack_frame_ns = None
    attack_frames = 0
    gt_path = os.path.join(run_dir, "ground_truth.csv")
    if os.path.isfile(gt_path):
        import csv as _csv
        with open(gt_path, newline="") as fh:
            for row in _csv.DictReader(fh):
                if row.get("label") == "ATTACK":
                    attack_frames += 1
                    if first_attack_frame_ns is None:
                        first_attack_frame_ns = int(row["t_ns"])

    alerts = []
    for line in lines:
        m = ALERT_RE.match(line.strip())
        if not m:
            continue
        ts = m.group("ts")
        try:
            epoch = datetime.datetime.strptime(ts[:26], "%Y-%m-%dT%H:%M:%S.%f") \
                .replace(tzinfo=datetime.timezone.utc).timestamp()
        except ValueError:
            continue
        t_ns = int(epoch * 1e9)
        if run_start_ns is None or not (run_start_ns <= t_ns <= (run_end_ns or t_ns) + 5e9):
            continue
        appid = m.group("appid")
        alerts.append({
            "t_ns": t_ns,
            "rule": m.group("rule"),
            "vector": m.group("vector"),
            "score": float(m.group("score")),
            "burst_ms": float(m.group("burst")),
            "proc_ms": float(m.group("proc")),
            "src": m.group("src"),
            "appid": None if appid == "None" else appid,
        })

    alerts.sort(key=lambda a: a["t_ns"])

    def first_after(ref_ns):
        for a in alerts:
            if ref_ns is not None and a["t_ns"] >= ref_ns:
                return a
        return None

    in_window = []
    out_window = []
    for a in alerts:
        if attack_start_ns and attack_end_ns and attack_start_ns <= a["t_ns"] <= attack_end_ns:
            in_window.append(a)
        else:
            out_window.append(a)

    # Detection is judged on alerts inside the attack window. Alerts outside it
    # are kept as a separate count: for attack scenarios the harness emits
    # legitimate reset writes, and for the idle baseline every alert is a false
    # positive.
    first_alert = in_window[0] if in_window else None
    attack_to_alert_ms = None
    if first_alert and attack_start_ns:
        attack_to_alert_ms = (first_alert["t_ns"] - attack_start_ns) / 1e6

    # Alert relative to the first malicious frame on the wire.
    frame_to_alert_ms = None
    if first_alert and first_attack_frame_ns:
        frame_to_alert_ms = (first_alert["t_ns"] - first_attack_frame_ns) / 1e6
        if frame_to_alert_ms < 0:
            frame_to_alert_ms = None

    record = {
        "scenario": scenario,
        "trial": trial,        "run_id": run_id,
        "campaign_s": round(dt, 2),
        "is_attack": attack_start_ns is not None,
        "attack_duration_ms": (round((attack_end_ns - attack_start_ns) / 1e6, 1)
                               if attack_start_ns and attack_end_ns else None),
        "alerts_total": len(alerts),
        "alerts_in_attack": len(in_window),
        "alerts_outside_attack": len(out_window),
        # Did the attack actually produce traffic on the wire? A run with zero
        # ATTACK-labelled frames is an infrastructure failure, not an IDS miss.
        "attack_frames": attack_frames,
        "attack_executed": (attack_frames > 0) if attack_start_ns else None,
        "detected": bool(first_alert),
        "attack_to_alert_ms": (round(attack_to_alert_ms, 3)
                               if attack_to_alert_ms is not None else None),
        "frame_to_alert_ms": (round(frame_to_alert_ms, 3)
                              if frame_to_alert_ms is not None else None),
        "first_rule": first_alert["rule"] if first_alert else None,
        "first_vector": first_alert["vector"] if first_alert else None,
        "first_score": first_alert["score"] if first_alert else None,
        "first_burst_ms": first_alert["burst_ms"] if first_alert else None,
        "first_proc_ms": first_alert["proc_ms"] if first_alert else None,
        "vectors": ",".join(sorted(set(a["vector"] for a in alerts))),
        "rules": ",".join(sorted(set(a["rule"] for a in alerts))),
    }

    exp = EXPECTED.get(scenario, {})
    in_vectors = set(a["vector"] for a in in_window)
    in_rules = set(a["rule"] for a in in_window)
    record["expected_vector"] = exp.get("vector")
    record["expected_rule"] = exp.get("rule")
    record["correct_vector"] = (exp.get("vector") in in_vectors) if exp.get("vector") else None
    record["correct_rule"] = (exp.get("rule") in in_rules) if exp.get("rule") else None

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "%s_t%d.json" % (scenario, trial)), "w") as fh:
        json.dump({"record": record, "alerts": alerts}, fh, indent=2)
    return record


def main():
    ap = argparse.ArgumentParser(description="Stage 7 live IDS benchmark")
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--scenarios", default=",".join(DEFAULT_SCENARIOS))
    ap.add_argument("--start-trial", type=int, default=1)
    ap.add_argument("--out-dir", default=OUT_DIR)
    args = ap.parse_args()

    names = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    records = []
    failures = []
    t_all = time.time()

    for name in names:
        for trial in range(args.start_trial, args.start_trial + args.trials):
            print("\n### %s trial %d ###" % (name, trial))
            try:
                rec = run_once(name, trial, args.out_dir)
            except Exception as exc:  # noqa: BLE001
                print("  HATA: %s" % exc)
                failures.append("%s_t%d" % (name, trial))
                continue
            records.append(rec)
            print("  alerts=%d detected=%s attack->alert=%sms rule=%s vector=%s"
                  % (rec["alerts_total"], rec["detected"],
                     rec["attack_to_alert_ms"], rec["first_rule"], rec["first_vector"]))

    if records:
        import csv
        path = os.path.join(args.out_dir, "stage7_runs.csv")
        with open(path, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(records[0].keys()))
            w.writeheader()
            w.writerows(records)
        print("\nyazildi:", path)

    print("\n=== kampanya bitti: %.1f dk, hata=%d ==="
          % ((time.time() - t_all) / 60.0, len(failures)))
    if failures:
        print("hatali kosular:", ", ".join(failures))
    return 0 if not failures else 1


if __name__ == "__main__":
    sys.exit(main())
