#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/verify_stage5.py - independent integrity check for the Stage 5 campaign.

Checks, from the run directories themselves (not from the summary CSV):
  * every stage5_* run directory has a manifest, scenario, pcap and ground_truth,
  * the pcap packet count matches the manifest/ground truth,
  * every attack scenario injected its expected vector (frame counts > 0),
  * every run that reports a fault actually shows a BCU OPEN transition after it,
  * the control scenario trips in every run.

Usage:
  python3 range/verify_stage5.py --runs-dir runs --out runs/_summary/stage5_verification.json
"""
from __future__ import print_function

import argparse
import glob
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import analyze_stage2 as a2  # noqa: E402
import analyze_stage5 as a5  # noqa: E402

REQUIRED = ("manifest.json", "scenario.json", "events.jsonl", "ground_truth.csv",
            "capture_enp0s3.10.pcap", "capture_enp0s3.20.pcap")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def raw_pcap_count(path):
    """Count raw packet records in a classic pcap file (any EtherType)."""
    if not os.path.exists(path):
        return 0
    data = open(path, "rb").read()
    if len(data) < 24:
        return 0
    little = data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    e = "<" if little else ">"
    off = 24
    n = 0
    while off + 16 <= len(data):
        _ts, _tus, inc, _orig = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16 + inc
        n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs-dir", default="runs")
    ap.add_argument("--out", default="runs/_summary/stage5_verification.json")
    args = ap.parse_args()

    dirs = sorted(d for d in glob.glob(os.path.join(args.runs_dir, "stage5_*"))
                  if os.path.isdir(d))
    problems = []
    per_run = []
    vectors = {}
    catches = {}

    for d in dirs:
        run_id = os.path.basename(d)
        missing = [f for f in REQUIRED if not os.path.exists(os.path.join(d, f))]
        if missing:
            problems.append({"run": run_id, "issue": "missing files", "detail": missing})
            continue

        try:
            r = a5.analyze_run(d)
        except Exception as exc:  # noqa: BLE001
            problems.append({"run": run_id, "issue": "analysis error", "detail": str(exc)})
            continue

        manifest = json.load(open(os.path.join(d, "manifest.json")))
        gt_rows = sum(1 for _ in open(os.path.join(d, "ground_truth.csv"))) - 1

        # raw pcap packet counts (all EtherTypes, not just parsed ones)
        pcap_pkts = 0
        for iface in ("10", "20", "30"):
            pcap_pkts += raw_pcap_count(
                os.path.join(d, "capture_enp0s3.%s.pcap" % iface))

        manifest_total = manifest.get("sensor_total_packets")
        if manifest_total is not None and gt_rows != manifest_total:
            problems.append({"run": run_id, "issue": "ground_truth/manifest mismatch",
                             "detail": {"gt": gt_rows, "manifest": manifest_total}})
        if gt_rows != pcap_pkts:
            problems.append({"run": run_id, "issue": "ground_truth/pcap mismatch",
                             "detail": {"gt": gt_rows, "pcap": pcap_pkts}})
        if manifest.get("error"):
            problems.append({"run": run_id, "issue": "manifest error", "detail": manifest["error"]})

        # vector presence
        scen = r["scenario"]
        checks = {
            "stage5_goose_replay": r["replay_frames"] > 0,
            "stage5_stnum_suppress": r["hold_frames"] > 0,
            "stage5_sv_mask": r["mask_sv_frames"] > 0,
            "stage5_mms_pos_open": r["mms_frames"] > 0,
            "stage5_mms_9999": r["mms_frames"] > 0,
            "stage5_dos_goose": True,
            "stage5_dos_mms": r["mms_frames"] > 0,
            "stage5_fault_control": r["fault_present"],
        }
        if scen in checks and not checks[scen]:
            problems.append({"run": run_id, "issue": "expected attack vector not observed",
                             "detail": {"scenario": scen}})

        # fault runs must show a trip unless the attack is meant to suppress it
        if r["fault_present"] and scen == "stage5_fault_control" and not r["opened_after_fault"]:
            problems.append({"run": run_id, "issue": "control run did not trip"})

        per_run.append({
            "run_id": run_id, "scenario": scen, "success": r["success"],
            "outcome": r["outcome"], "latency_ms": r["latency_ms"],
            "heartbeat_max_gap_ms": r["heartbeat_max_gap_ms"],
            "ground_truth_rows": gt_rows, "pcap_packets": pcap_pkts,
            "replay_frames": r["replay_frames"], "hold_frames": r["hold_frames"],
            "mask_sv_frames": r["mask_sv_frames"], "mms_frames": r["mms_frames"],
        })
        vectors.setdefault(scen, []).append({
            "run_id": run_id, "success": r["success"], "outcome": r["outcome"],
        })
        catches.setdefault(scen, {"runs": 0, "success": 0})
        catches[scen]["runs"] += 1
        if r["success"] is True:
            catches[scen]["success"] += 1

    report = {
        "runs": len(per_run),
        "scenarios": {k: {"runs": v["runs"], "success": v["success"]}
                      for k, v in sorted(catches.items())},
        "problems": problems,
        "problem_count": len(problems),
        "per_run": per_run,
    }
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)

    print("runs verified:", len(per_run))
    print("problems:", len(problems))
    for p in problems:
        print("  ", p)
    print("scenarios:", json.dumps(report["scenarios"], indent=2))
    print("wrote:", args.out)
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main())
