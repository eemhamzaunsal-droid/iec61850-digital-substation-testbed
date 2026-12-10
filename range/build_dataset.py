#!/usr/bin/env python3
"""Merge captured features and labels using deterministic, run-level splits."""
import argparse
import collections
import csv
import json
import os
import random
import sys


FIELDS = [
    "run_id", "scenario", "split", "frame_index", "t_ns", "iface",
    "eth", "proto", "src", "dst", "len", "appid", "st_num", "sq_num",
    "vlan_vid", "vlan_pcp", "src_ip", "dst_ip", "sport", "dport",
    "tcp_flags", "tcp_payload", "gocb_ref", "go_id", "conf_rev", "entries",
    "interarrival_ms", "st_changed", "sq_delta", "label", "label_phase",
]


def read_run(directory):
    with open(os.path.join(directory, "manifest.json"), encoding="utf-8") as fh:
        manifest = json.load(fh)
    with open(os.path.join(directory, "features.jsonl"), encoding="utf-8") as fh:
        frames = [json.loads(line) for line in fh if line.strip()]
    # label.py uses Python's stable sort, preserving order for equal timestamps.
    frames.sort(key=lambda frame: frame.get("t_ns", 0))
    with open(os.path.join(directory, "ground_truth.csv"), newline="", encoding="utf-8") as fh:
        labels = list(csv.DictReader(fh))
    if len(frames) != len(labels) or len(frames) != manifest["sensor_total_packets"]:
        raise ValueError("frame count mismatch: " + directory)
    for index, (frame, label) in enumerate(zip(frames, labels)):
        for key in ("t_ns", "iface", "eth", "proto", "src", "dst",
                    "appid", "st_num", "sq_num", "vlan_vid", "vlan_pcp"):
            if str(frame.get(key, "")) != label.get(key, ""):
                raise ValueError("%s frame %d: %s mismatch" % (directory, index, key))
    return manifest, frames, labels


def splits_for(runs, seed):
    groups = collections.defaultdict(list)
    for directory, manifest in runs:
        groups[manifest["scenario"]].append((directory, manifest))
    rng = random.Random(seed)
    assignments = {}
    for scenario in sorted(groups):
        group = sorted(groups[scenario], key=lambda x: x[1]["run_id"])
        rng.shuffle(group)
        n = len(group)
        # A singleton control is train-only; no claim of stratification there.
        n_test = max(1, round(n * .15)) if n >= 3 else 0
        n_val = max(1, round(n * .15)) if n >= 3 else 0
        for i, (_, manifest) in enumerate(group):
            split = "test" if i < n_test else "validation" if i < n_test + n_val else "train"
            assignments[manifest["run_id"]] = split
    return assignments


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", action="append", required=True,
                    help="Explicit run directory; repeat for each run.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    runs = []
    ids = set()
    for directory in args.run_dir:
        manifest, _, _ = read_run(directory)
        if manifest["run_id"] in ids:
            raise ValueError("duplicate run_id: " + manifest["run_id"])
        ids.add(manifest["run_id"])
        runs.append((directory, manifest))
    assignment = splits_for(runs, args.seed)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    counts = collections.Counter()
    run_counts = collections.Counter()
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=FIELDS, extrasaction="ignore")
        writer.writeheader()
        for directory, manifest in sorted(runs, key=lambda x: x[1]["run_id"]):
            _, frames, labels = read_run(directory)
            run_id = manifest["run_id"]
            split = assignment[run_id]
            run_counts[(split, manifest["scenario"])] += 1
            previous = {}
            for index, (frame, truth) in enumerate(zip(frames, labels)):
                key = (frame.get("iface"), frame.get("src"), frame.get("dst"),
                       frame.get("proto"), frame.get("appid"),
                       frame.get("src_ip"), frame.get("dst_ip"),
                       frame.get("sport"), frame.get("dport"))
                prev = previous.get(key)
                record = dict(frame)
                record.update(run_id=run_id, scenario=manifest["scenario"], split=split,
                              frame_index=index, label=truth["label"],
                              label_phase=truth["label_phase"])
                if prev:
                    record["interarrival_ms"] = (frame["t_ns"] - prev["t_ns"]) / 1e6
                    if "st_num" in frame and "st_num" in prev:
                        record["st_changed"] = int(frame["st_num"] != prev["st_num"])
                    if "sq_num" in frame and "sq_num" in prev:
                        record["sq_delta"] = frame["sq_num"] - prev["sq_num"]
                previous[key] = frame
                writer.writerow(record)
                counts[(split, truth["label"])] += 1
    report = {
        "seed": args.seed, "runs": len(runs), "frames": sum(counts.values()),
        "split_runs": [{"split": s, "scenario": c, "count": n}
                       for (s, c), n in sorted(run_counts.items())],
        "split_labels": [{"split": s, "label": c, "count": n}
                         for (s, c), n in sorted(counts.items())],
        "assignments": assignment,
        "note": "REACTION denotes legitimate traffic during the attack phase, not necessarily a causal reaction. Singleton scenarios are train-only.",
    }
    with open(args.out + ".summary.json", "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
