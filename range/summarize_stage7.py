#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/summarize_stage7.py - Stage 7 live IDS benchmark tables.

Input : runs/_stage7/stage7_runs.csv
Output: range/results/stage7_summary.csv
        range/results/stage7_latency.csv
        range/results/stage7_false_alarms.csv
"""
from __future__ import print_function

import argparse
import os
import statistics

import pandas as pd

TRIALS = 5


def median(xs):
    xs = [x for x in xs if x is not None and x == x]
    return round(statistics.median(xs), 3) if xs else None


def pct(xs, p):
    xs = sorted(x for x in xs if x is not None and x == x)
    if not xs:
        return None
    k = max(0, min(len(xs) - 1, int(round((p / 100.0) * (len(xs) - 1)))))
    return round(xs[k], 3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-csv", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    df = pd.read_csv(args.in_csv)

    rows = []
    for scen, g in df.groupby("scenario", sort=True):
        attacked = g[g["is_attack"] == True]  # noqa: E712
        executed = attacked[attacked["attack_executed"] == True]  # noqa: E712
        detected = executed[executed["detected"] == True]  # noqa: E712
        lat = detected["frame_to_alert_ms"].tolist()
        rows.append({
            "scenario": scen,
            "trials": int(len(g)),
            "attack_trials": int(len(attacked)),
            "attack_executed": int(len(executed)),
            "detected": int(len(detected)),
            "detection_rate": (round(len(detected) / len(executed), 4)
                               if len(executed) else None),
            "correct_rule": (round(float(executed["correct_rule"].astype("boolean")
                                          .fillna(False).astype(bool).sum()) / len(executed), 4)
                             if len(executed) else None),
            "frame_to_alert_median_ms": median(lat),
            "frame_to_alert_p95_ms": pct(lat, 95),
            "alerts_in_attack_median": median(g["alerts_in_attack"].tolist()),
            "alerts_outside_attack_median": median(g["alerts_outside_attack"].tolist()),
            "first_rule": ";".join(sorted(set(detected["first_rule"].dropna()
                                              .astype(str)))) or None,
        })

    summary = pd.DataFrame(rows)
    p1 = os.path.join(args.out_dir, "stage7_summary.csv")
    summary.to_csv(p1, index=False)
    print("wrote", p1)
    print(summary.to_string(index=False))

    # Latency table (detected attack runs only).
    det = df[(df["is_attack"] == True) & (df["detected"] == True)]  # noqa: E712
    lat_rows = []
    for scen, g in det.groupby("scenario", sort=True):
        vals = [v for v in g["frame_to_alert_ms"].tolist() if v is not None and v == v]
        if not vals:
            continue
        lat_rows.append({
            "scenario": scen,
            "n": int(len(vals)),
            "min_ms": round(min(vals), 3),
            "median_ms": median(vals),
            "max_ms": round(max(vals), 3),
            "p95_ms": pct(vals, 95),
            "sensor_proc_median_ms": median(g["first_proc_ms"].tolist()),
        })
    p2 = os.path.join(args.out_dir, "stage7_latency.csv")
    pd.DataFrame(lat_rows).to_csv(p2, index=False)
    print("\nwrote", p2)
    print(pd.DataFrame(lat_rows).to_string(index=False))

    # False alarms: idle baseline only (no attack window by definition).
    idle = df[df["is_attack"] == False]  # noqa: E712
    fa_rows = []
    for scen, g in idle.groupby("scenario", sort=True):
        per_run = g["alerts_total"].tolist()
        fa_rows.append({
            "scenario": scen,
            "runs": int(len(g)),
            "alerts_total": int(sum(per_run)),
            "alerts_per_run_median": median(per_run),
            "runs_with_zero_alerts": int(sum(1 for v in per_run if v == 0)),
            "false_alarm_runs": int(sum(1 for v in per_run if v > 0)),
        })
    p3 = os.path.join(args.out_dir, "stage7_false_alarms.csv")
    pd.DataFrame(fa_rows).to_csv(p3, index=False)
    print("\nwrote", p3)
    if fa_rows:
        print(pd.DataFrame(fa_rows).to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
