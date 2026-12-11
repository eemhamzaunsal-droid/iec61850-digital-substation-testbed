#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/verify_stage6.py - integrity check for the Stage 6 dataset and model.

Checks, independently of the builder:
  * dataset row count equals the sum of every run's features.jsonl,
  * every run appears exactly once and all its rows share one split,
  * the split assignment is reproducible from the seed (splits_for),
  * every relabeled frame belongs to a scenario with a documented correction,
  * the IDS report's rows_used equals dataset rows minus UNCERTAIN.

Usage:
  python3 range/verify_stage6.py --dataset runs/_stage6/dataset.csv \
      --campaign runs/_stage3/heartbeat_20261210_0043/campaign.json \
      --stage5-glob "runs/stage5_*_t*_20261210-14*" \
      --out runs/_stage6/verification.json
"""
from __future__ import print_function

import argparse
import csv
import glob
import json
import os
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_dataset as B  # noqa: E402
import build_stage6_dataset as S6  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--campaign", required=True)
    ap.add_argument("--stage5-glob", default="runs/stage5_*_t*")
    ap.add_argument("--ids-dir", default=None)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    problems = []
    camp = json.load(open(args.campaign, encoding="utf-8"))
    dirs = []
    for e in camp["runs"]:
        dirs.extend(e["directories"])
    dirs.extend(sorted(d for d in glob.glob(args.stage5_glob) if os.path.isdir(d)))
    dirs = sorted(set(dirs))

    expected_frames = 0
    by_run = {}
    for d in dirs:
        m = json.load(open(os.path.join(d, "manifest.json"), encoding="utf-8"))
        n = sum(1 for line in open(os.path.join(d, "features.jsonl"), encoding="utf-8")
                if line.strip())
        expected_frames += n
        by_run[m["run_id"]] = {"dir": d, "frames": n, "scenario": m["scenario"]}

    rows = 0
    per_run = Counter()
    per_run_split = defaultdict(set)
    labels = Counter()
    split_labels = Counter()
    for r in csv.DictReader(open(args.dataset, encoding="utf-8")):
        rows += 1
        per_run[r["run_id"]] += 1
        per_run_split[r["run_id"]].add(r["split"])
        labels[r["label"]] += 1
        split_labels[(r["split"], r["label"])] += 1

    if rows != expected_frames:
        problems.append({"issue": "frame count mismatch",
                         "detail": {"dataset": rows, "runs": expected_frames}})

    missing = sorted(set(by_run) - set(per_run))
    extra = sorted(set(per_run) - set(by_run))
    if missing or extra:
        problems.append({"issue": "run set mismatch",
                         "detail": {"missing": missing, "extra": extra}})

    for run_id, n in per_run.items():
        if run_id in by_run and n != by_run[run_id]["frames"]:
            problems.append({"issue": "per-run frame mismatch",
                             "detail": {"run": run_id, "dataset": n,
                                        "features": by_run[run_id]["frames"]}})

    multi = {k: sorted(v) for k, v in per_run_split.items() if len(v) != 1}
    if multi:
        problems.append({"issue": "run spans multiple splits", "detail": multi})

    # Reproduce the split assignment independently.
    runs = [(by_run[r]["dir"],
             json.load(open(os.path.join(by_run[r]["dir"], "manifest.json"),
                            encoding="utf-8")))
            for r in by_run]
    assignment = B.splits_for(runs, args.seed)
    seen = {}
    for run_id, splits in per_run_split.items():
        seen[run_id] = sorted(splits)[0]
    diff = {r: [assignment.get(r), seen.get(r)] for r in seen
            if assignment.get(r) != seen.get(r)}
    if diff:
        problems.append({"issue": "split assignment not reproducible", "detail": diff})

    # Relabeled frames must belong to corrected scenarios.
    allowed = set(S6.CORRECTIONS)
    bad_scen = set()
    for d in dirs:
        m = json.load(open(os.path.join(d, "manifest.json"), encoding="utf-8"))
        if m["scenario"] in allowed:
            continue
        frames, labels2 = S6.relabel(d)
        orig = S6.original_labels(d)
        for (lab, _), (o_lab, _) in zip(labels2, orig):
            if lab != o_lab:
                bad_scen.add(m["scenario"])
                break
    if bad_scen:
        problems.append({"issue": "relabel outside documented scenarios",
                         "detail": sorted(bad_scen)})

    report = {
        "dataset": os.path.abspath(args.dataset),
        "runs": len(per_run),
        "frames": rows,
        "expected_frames": expected_frames,
        "labels": dict(labels),
        "split_frames": [{"split": s, "label": l, "count": n}
                         for (s, l), n in sorted(split_labels.items())],
        "split_runs": {s: sum(1 for v in seen.values() if v == s)
                       for s in ("train", "validation", "test")},
        "relabel_scenarios": sorted(allowed),
        "problems": problems,
        "problem_count": len(problems),
    }

    if args.ids_dir:
        rep_p = os.path.join(args.ids_dir, "stage6_report.json")
        if os.path.exists(rep_p):
            rep = json.load(open(rep_p, encoding="utf-8"))
            expect_used = rows - labels.get("UNCERTAIN", 0)
            report["ids_rows_used"] = rep.get("rows_used")
            report["ids_rows_expected"] = expect_used
            if rep.get("rows_used") != expect_used:
                problems.append({"issue": "IDS rows_used mismatch",
                                 "detail": {"report": rep.get("rows_used"),
                                            "expected": expect_used}})
            report["problem_count"] = len(problems)

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print("runs:", report["runs"], "frames:", report["frames"])
    print("split runs:", report["split_runs"])
    print("labels:", report["labels"])
    print("problems:", report["problem_count"])
    for p in problems:
        print("  ", p)
    print("wrote:", args.out)
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
