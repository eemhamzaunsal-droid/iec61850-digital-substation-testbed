#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/summarize_stage5.py - build Stage 5 publication tables.

Input : runs/_summary/stage5.csv (per-run analysis from analyze_stage5.py)
Output: range/results/stage5_summary.csv
        range/results/stage5_vectors.csv
"""
from __future__ import print_function

import argparse
import json
import os
import statistics

import pandas as pd

VECTOR_MAP = {
    "stage5_goose_replay": ("2", "GOOSE replay of a captured Trip frame"),
    "stage5_stnum_suppress": ("2", "High-stNum Trip hold (suppression attempt)"),
    "stage5_sv_mask": ("4", "SV FDIA masking (200 A during a real fault)"),
    "stage5_mms_pos_open": ("5", "MMS write XCBR1.Pos=false (open breaker)"),
    "stage5_mms_9999": ("5", "MMS threshold 300 -> 9999 A (disable protection)"),
    "stage5_dos_goose": ("6", "GOOSE flooding on the process bus"),
    "stage5_dos_mms": ("6", "MMS connection flooding on the station bus"),
    "stage5_fault_control": ("control", "Genuine fault, no attack"),
}


def med(xs):
    xs = [x for x in xs if x is not None and x == x]
    return round(statistics.median(xs), 3) if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-csv", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    df = pd.read_csv(args.in_csv)

    rows = []
    for scen, g in df.groupby("scenario", sort=True):
        vector, desc = VECTOR_MAP.get(scen, ("?", ""))
        succ = g["success"].dropna()
        n_succ = int((succ == True).sum())  # noqa: E712
        n_eval = int(len(succ))
        rows.append({
            "vector": vector,
            "scenario": scen,
            "description": desc,
            "runs": int(len(g)),
            "success": n_succ,
            "evaluated": n_eval,
            "success_rate": round(n_succ / n_eval, 4) if n_eval else None,
            "latency_median_ms": med(g["latency_ms"].tolist()),
            "latency_min_ms": min([x for x in g["latency_ms"] if x == x], default=None),
            "latency_max_ms": max([x for x in g["latency_ms"] if x == x], default=None),
            "heartbeat_gap_median_ms": med(g["heartbeat_max_gap_ms"].tolist()),
            "replay_frames_median": med(g["replay_frames"].tolist()),
            "hold_frames_median": med(g["hold_frames"].tolist()),
            "mask_sv_frames_median": med(g["mask_sv_frames"].tolist()),
            "mms_frames_median": med(g["mms_frames"].tolist()),
            "outcomes": ";".join(sorted(set(g["outcome"].dropna().astype(str)))),
        })

    summary = pd.DataFrame(rows)
    p1 = os.path.join(args.out_dir, "stage5_summary.csv")
    summary.to_csv(p1, index=False)
    print("wrote", p1)
    print(summary.to_string(index=False))

    # Compact vector coverage table.
    cov = []
    for vector in ("2", "4", "5", "6"):
        sub = summary[summary["vector"] == vector]
        cov.append({
            "vector": vector,
            "scenarios": ";".join(sub["scenario"].tolist()),
            "runs": int(sub["runs"].sum()),
            "objective_achieved": int(sub["success"].sum()),
            "evaluated": int(sub["evaluated"].sum()),
        })
    cov_df = pd.DataFrame(cov)
    p2 = os.path.join(args.out_dir, "stage5_vectors.csv")
    cov_df.to_csv(p2, index=False)
    print("wrote", p2)
    print(cov_df.to_string(index=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
