#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/summarize_stage6.py - per-vector IDS tables for the Stage 6 model.

Maps every scenario back to the six attack vectors and reports, on the test
split, the detection rate, false-positive rate and the 0-100 grade.
"""
from __future__ import print_function

import argparse
import json
import os

import pandas as pd

PRIMARY = {"features": "behavioral", "model": "rf", "operating_point": "thr0.5"}

VECTOR = {
    "stage1_trip": ("1", "GOOSE spoof trip (0x8001)"),
    "stage1_bfp": ("1", "GOOSE spoof BFP trip (0x8004)"),
    "stage1_ctrl": ("1", "GOOSE spoof control (0x8008)"),
    "stage5_goose_replay": ("2", "GOOSE replay of a captured Trip frame"),
    "stage5_stnum_suppress": ("2", "High-stNum Trip hold"),
    "stage2_sv_trip": ("3", "SV FDIA high current (500 A)"),
    "stage2_sv_trip_400a_control": ("3", "SV FDIA 400 A positive control"),
    "stage5_sv_mask": ("4", "SV FDIA masking (200 A during real fault)"),
    "stage2_mms_low": ("5", "MMS threshold 300 -> 50 A"),
    "stage2_mms_bypass": ("5", "MMS threshold 300 -> 5000 A + 400 A SV"),
    "stage5_mms_9999": ("5", "MMS threshold 300 -> 9999 A"),
    "stage5_mms_pos_open": ("5", "MMS write XCBR1.Pos=false"),
    "stage5_dos_goose": ("6", "GOOSE flooding"),
    "stage5_dos_mms": ("6", "MMS connection flooding"),
    "normal_10s": ("-", "Normal operation"),
    "stage5_fault_control": ("-", "Genuine fault, no attack"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    scen = pd.read_csv(os.path.join(args.ids_dir, "stage6_scenarios.csv"))
    grades = pd.read_csv(os.path.join(args.ids_dir, "stage6_grades.csv"))
    runs = pd.read_csv(os.path.join(args.ids_dir, "stage6_runs.csv"))

    key = ["features", "model", "split", "operating_point"]
    mask = (
        (scen["features"] == PRIMARY["features"])
        & (scen["model"] == PRIMARY["model"])
        & (scen["operating_point"] == PRIMARY["operating_point"])
        & (scen["split"] == "test")
    )
    test = scen[mask].copy()
    test["vector"] = test["scenario"].map(lambda s: VECTOR.get(s, ("?", ""))[0])
    test["description"] = test["scenario"].map(lambda s: VECTOR.get(s, ("", s))[1])
    test = test.sort_values(["vector", "scenario"])

    cols = ["vector", "scenario", "description", "frames", "attack_frames",
            "benign_frames", "tp", "fp", "detection_rate", "false_positive_rate",
            "score_0_100"]
    per_scen = test[cols]
    p1 = os.path.join(args.out_dir, "stage6_scenario_grades.csv")
    per_scen.to_csv(p1, index=False)
    print("wrote", p1)

    # Per-vector aggregate: pooled frame counts (not an average of averages).
    rows = []
    for vec in ("1", "2", "3", "4", "5", "6", "-"):
        g = test[test["vector"] == vec]
        if g.empty:
            continue
        atk = int(g["attack_frames"].sum())
        tp = int(g["tp"].sum())
        fp = int(g["fp"].sum())
        ben = int(g["benign_frames"].sum())
        det = tp / atk if atk else None
        fpr = fp / ben if ben else None
        rows.append({
            "vector": vec,
            "scenarios": ";".join(g["scenario"].tolist()),
            "test_runs": int(g["frames"].count()),
            "attack_frames": atk,
            "benign_frames": ben,
            "tp": tp, "fp": fp,
            "detection_rate": round(det, 4) if det is not None else None,
            "false_positive_rate": round(fpr, 4) if fpr is not None else None,
            "score_0_100": (round(100 * (0.5 * det + 0.5 * (1 - fpr)), 2)
                            if det is not None and fpr is not None else None),
        })
    vec_df = pd.DataFrame(rows)
    p2 = os.path.join(args.out_dir, "stage6_vectors.csv")
    vec_df.to_csv(p2, index=False)
    print("wrote", p2)
    print(vec_df.to_string(index=False))

    # Run-level detection for the primary variant.
    rmask = (
        (runs["features"] == PRIMARY["features"])
        & (runs["model"] == PRIMARY["model"])
        & (runs["operating_point"] == PRIMARY["operating_point"])
        & (runs["split"] == "test")
    )
    rt = runs[rmask]
    rl = []
    for scen_name, g in rt.groupby("scenario", sort=True):
        atk = g[g["is_attack_run"] == True]  # noqa: E712
        nor = g[g["is_attack_run"] == False]  # noqa: E712
        rl.append({
            "vector": VECTOR.get(scen_name, ("?", ""))[0],
            "scenario": scen_name,
            "attack_runs": int(len(atk)),
            "attack_runs_caught": int(atk["caught"].sum()),
            "normal_runs": int(len(nor)),
            "normal_runs_false_alarm": int(nor["false_alarm"].sum()),
        })
    p3 = os.path.join(args.out_dir, "stage6_runlevel.csv")
    pd.DataFrame(rl).to_csv(p3, index=False)
    print("wrote", p3)

    with open(os.path.join(args.ids_dir, "stage6_report.json"), encoding="utf-8") as fh:
        rep = json.load(fh)
    with open(os.path.join(args.out_dir, "stage6_provenance.json"), "w", encoding="utf-8") as fh:
        json.dump({
            "source": os.path.abspath(args.ids_dir),
            "dataset_rows": rep["dataset_rows_total"],
            "rows_used": rep["rows_used"],
            "split_runs": rep["split_runs"],
            "seed": rep["seed"],
            "primary": PRIMARY,
            "grading_rubric": rep["grading_rubric"],
            "caveats": rep["caveats"],
        }, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
