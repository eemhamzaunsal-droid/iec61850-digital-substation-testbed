#!/usr/bin/env python3
"""Build compact Stage 4 publication tables from the raw IDS outputs."""

from __future__ import annotations

import argparse
import json
import os

import pandas as pd

PRIMARY = {"features": "behavioral", "model": "rf", "operating_point": "thr0.5"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage4-dir", required=True)
    ap.add_argument("--out-dir", required=True)
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    s4 = args.stage4_dir

    metrics = pd.read_csv(os.path.join(s4, "stage4_metrics.csv"))
    grades = pd.read_csv(os.path.join(s4, "stage4_grades.csv"))
    scen = pd.read_csv(os.path.join(s4, "stage4_scenarios.csv"))
    runs = pd.read_csv(os.path.join(s4, "stage4_runs.csv"))

    # 1) Summary: metrics + aggregate grade joined per variant/split/operating point.
    key = ["features", "model", "split", "operating_point"]
    mcols = ["threshold", "n", "positives", "tp", "fp", "fn", "tn", "accuracy", "precision",
             "recall", "f1", "mcc", "fpr", "roc_auc", "pr_auc"]
    gcols = ["weighted_score_0_100", "detection_rate_weighted",
             "false_positive_rate_weighted", "scenarios_scored"]
    summary = metrics[key + mcols].merge(grades[key + gcols], on=key, how="left")

    # 2) Run-level detection and false alarms for every variant.
    rl = []
    for k, g in runs.groupby(key, sort=True):
        atk = g[g["is_attack_run"] == True]  # noqa: E712
        nor = g[g["is_attack_run"] == False]  # noqa: E712
        rl.append({
            **dict(zip(key, k)),
            "attack_runs": int(len(atk)),
            "attack_runs_caught": int(atk["caught"].sum()),
            "normal_runs": int(len(nor)),
            "normal_runs_false_alarm": int(nor["false_alarm"].sum()),
        })
    runlevel = pd.DataFrame(rl)

    # 3) Scenario grades at the primary operating point on test.
    mask = (
        (scen["features"] == PRIMARY["features"])
        & (scen["model"] == PRIMARY["model"])
        & (scen["operating_point"] == PRIMARY["operating_point"])
        & (scen["split"] == "test")
    )
    primary_scen = scen[mask].drop(columns=["model", "features", "operating_point"])
    primary_scen = primary_scen.sort_values("scenario")

    # 4) Confusion matrix at the primary operating point on test.
    pm = metrics[
        (metrics["features"] == PRIMARY["features"])
        & (metrics["model"] == PRIMARY["model"])
        & (metrics["operating_point"] == PRIMARY["operating_point"])
        & (metrics["split"] == "test")
    ].iloc[0]
    confusion = pd.DataFrame([{
        "split": "test", "tp": int(pm["tp"]), "fp": int(pm["fp"]),
        "fn": int(pm["fn"]), "tn": int(pm["tn"]),
        "precision": pm["precision"], "recall": pm["recall"], "f1": pm["f1"],
    }])

    paths = {
        "stage4_summary.csv": summary,
        "stage4_runlevel.csv": runlevel,
        "stage4_scenario_grades.csv": primary_scen,
        "stage4_confusion.csv": confusion,
    }
    for name, table in paths.items():
        table.to_csv(os.path.join(args.out_dir, name), index=False)
        print(name, table.shape)

    # Provenance stub next to the tables.
    with open(os.path.join(s4, "stage4_report.json"), encoding="utf-8") as fh:
        rep = json.load(fh)
    with open(os.path.join(args.out_dir, "stage4_provenance.json"), "w", encoding="utf-8") as fh:
        json.dump({
            "source": os.path.abspath(s4),
            "generated_at_iso": rep["generated_at_iso"],
            "seed": rep["seed"],
            "primary": PRIMARY,
            "grading_rubric": rep["grading_rubric"],
            "caveats": rep["caveats"],
        }, fh, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
