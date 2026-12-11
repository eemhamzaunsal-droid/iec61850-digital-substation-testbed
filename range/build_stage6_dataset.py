#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/build_stage6_dataset.py - Stage 6 dataset: Stage 3 + Stage 5 runs.

Why a separate builder instead of reusing build_dataset.py?
-----------------------------------------------------------
Stage 5 was labeled by the identity matcher in label.py, which keys on source
MAC. Two vectors are therefore mislabeled in the raw Stage 5 ground truth:

  * MMS vectors (mms_9999, mms_pos_open, dos_mms): the attacker joins the
    station bus on a second interface whose MAC is assigned by Docker
    (02:42:0a:0a:14:d9), not the spoofed process-bus MAC. The attack block in
    those scenarios only declared src_macs, so ~all MMS attack frames were
    labeled REACTION.
  * GOOSE replay: the replayed frames carry the *legitimate* protection MAC by
    construction, so no identity rule can mark them. They are only detectable
    by stNum regression.

This builder applies a corrected, documented label policy:
  1. MMS vectors additionally match src_ips = 10.10.20.217.
  2. Replay frames inside the attack window with a stale (non-increasing)
     Trip stNum are ATTACK.

Original Stage 5 artifacts are left untouched; the delta is reported.

Usage:
  python3 range/build_stage6_dataset.py \
      --campaign runs/_stage3/heartbeat_20261210_0043/campaign.json \
      --stage5-glob "runs/stage5_*_t*_20261210-14*" \
      --out runs/_stage6/dataset.csv
"""
from __future__ import print_function

import argparse
import collections
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import build_dataset as B  # noqa: E402
import label as L  # noqa: E402

PROT_TRIP_APPID = 0x8001

# Corrected attack identity per Stage 5 scenario. The value REPLACES the
# scenario's attack block, because frame_matches() ANDs every declared field:
# keeping src_macs would still require the spoofed process-bus MAC.
CORRECTIONS = {
    # MMS vectors: attacker is 10.10.20.217 on the station bus (Docker MAC).
    "stage5_mms_9999": {"attack": {"src_ips": ["10.10.20.217"],
                                   "protos": ["tcp"]}},
    "stage5_mms_pos_open": {"attack": {"src_ips": ["10.10.20.217"],
                                       "protos": ["tcp"]}},
    "stage5_dos_mms": {"attack": {"src_ips": ["10.10.20.217"],
                                  "protos": ["tcp"]}},
    # Replay: replayed frames carry the legitimate MAC, so no identity rule can
    # mark them. Use a never-matching identity so the window falls through to
    # REACTION, and let the stale-stNum rule promote only the replays.
    "stage5_goose_replay": {"attack": {"src_ips": ["0.0.0.0"]},
                            "replay_stale": True},
}


def relabel(run_dir, guard_ms=30.0):
    """Return (frames, labels) where labels is a list of (label, phase)."""
    guard_ns = int(guard_ms * 1e6)
    events = L.load_events(os.path.join(run_dir, "events.jsonl"))
    windows = L.build_windows(events)
    scenario = L.load_scenario(run_dir)
    phases = scenario.get("phases", [])
    name = scenario.get("name") or os.path.basename(run_dir).split("_t")[0]
    corr = CORRECTIONS.get(name, {})

    for w in windows:
        idx = w.get("index")
        atk = None
        if isinstance(idx, int) and 0 <= idx < len(phases):
            atk = phases[idx].get("attack")
        if corr:
            atk = corr.get("attack")
        w["attack"] = atk
        w["replay_stale"] = bool(corr.get("replay_stale"))

    attack_windows = [w for w in windows
                      if str(w.get("label", "NORMAL")).upper() != "NORMAL"]

    frames = [json.loads(line) for line in open(
        os.path.join(run_dir, "features.jsonl"), encoding="utf-8") if line.strip()]
    frames.sort(key=lambda r: r.get("t_ns", 0))

    labels = []
    max_st = {}
    for rec in frames:
        t = rec.get("t_ns", 0)
        lab, ph = L.label_frame(t, rec, attack_windows, guard_ns)

        # Replay rule: a stale Trip stNum inside the attack window is an attack.
        if lab in ("REACTION", "NORMAL", "ATTACKER_ACTIVITY"):
            for w in attack_windows:
                if not w.get("replay_stale"):
                    continue
                if not (w["start_ns"] <= t <= w["end_ns"]):
                    continue
                if rec.get("appid") != PROT_TRIP_APPID:
                    continue
                st = rec.get("st_num")
                if st is None:
                    continue
                prev_max = max_st.get(PROT_TRIP_APPID)
                if prev_max is not None and st < prev_max:
                    lab, ph = "ATTACK", w["phase"]
                break

        cur = rec.get("st_num")
        if rec.get("appid") == PROT_TRIP_APPID and cur is not None:
            if max_st.get(PROT_TRIP_APPID) is None or cur > max_st[PROT_TRIP_APPID]:
                max_st[PROT_TRIP_APPID] = cur
        labels.append((lab, ph))
    return frames, labels


def original_labels(run_dir):
    import csv
    with open(os.path.join(run_dir, "ground_truth.csv"), newline="",
              encoding="utf-8") as fh:
        return [(r["label"], r.get("label_phase") or None) for r in csv.DictReader(fh)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--campaign", default=None,
                    help="Stage 3 campaign.json whose runs are included")
    ap.add_argument("--stage5-glob", default="runs/stage5_*_t*")
    ap.add_argument("--out", required=True)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()

    dirs = []
    if args.campaign:
        camp = json.load(open(args.campaign, encoding="utf-8"))
        for entry in camp["runs"]:
            dirs.extend(entry["directories"])
    dirs.extend(sorted(d for d in glob.glob(args.stage5_glob) if os.path.isdir(d)))
    dirs = sorted(set(dirs))

    runs = []
    ids = set()
    for d in dirs:
        manifest = json.load(open(os.path.join(d, "manifest.json"), encoding="utf-8"))
        if manifest["run_id"] in ids:
            raise ValueError("duplicate run_id: " + manifest["run_id"])
        ids.add(manifest["run_id"])
        runs.append((d, manifest))

    print("runs:", len(runs))
    assignment = B.splits_for(runs, args.seed)

    counts = collections.Counter()
    run_counts = collections.Counter()
    delta = collections.Counter()
    total_changed = 0
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)

    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        writer = B.csv.DictWriter(fh, fieldnames=B.FIELDS, extrasaction="ignore")
        writer.writeheader()
        for directory, manifest in sorted(runs, key=lambda x: x[1]["run_id"]):
            frames, labels = relabel(directory)
            orig = original_labels(directory)
            if len(frames) != len(orig):
                raise ValueError("label count mismatch: " + directory)
            run_id = manifest["run_id"]
            split = assignment[run_id]
            run_counts[(split, manifest["scenario"])] += 1
            previous = {}
            changed_here = 0
            for index, (frame, (lab, ph)) in enumerate(zip(frames, labels)):
                o_lab, o_ph = orig[index]
                if lab != o_lab:
                    changed_here += 1
                    delta[(manifest["scenario"], o_lab, lab)] += 1
                key = (frame.get("iface"), frame.get("src"), frame.get("dst"),
                       frame.get("proto"), frame.get("appid"),
                       frame.get("src_ip"), frame.get("dst_ip"),
                       frame.get("sport"), frame.get("dport"))
                prev = previous.get(key)
                record = dict(frame)
                record.update(run_id=run_id, scenario=manifest["scenario"], split=split,
                              frame_index=index, label=lab, label_phase=ph or "")
                if prev:
                    record["interarrival_ms"] = (frame["t_ns"] - prev["t_ns"]) / 1e6
                    if "st_num" in frame and "st_num" in prev:
                        record["st_changed"] = int(frame["st_num"] != prev["st_num"])
                    if "sq_num" in frame and "sq_num" in prev:
                        record["sq_delta"] = frame["sq_num"] - prev["sq_num"]
                previous[key] = frame
                writer.writerow(record)
                counts[(split, lab)] += 1
            total_changed += changed_here

    report = {
        "seed": args.seed,
        "runs": len(runs),
        "frames": sum(counts.values()),
        "label_policy": {
            "base": "range/label.py identity matcher",
            "corrections": CORRECTIONS,
            "note": "MMS vectors match src_ips=10.10.20.217 (Docker-assigned station-bus MAC); "
                    "replay frames match by stale Trip stNum because they carry the legitimate MAC.",
        },
        "relabel_delta_frames": total_changed,
        "relabel_delta": [{"scenario": s, "from": a, "to": b, "frames": n}
                          for (s, a, b), n in sorted(delta.items())],
        "split_runs": [{"split": s, "scenario": c, "count": n}
                       for (s, c), n in sorted(run_counts.items())],
        "split_labels": [{"split": s, "label": c, "count": n}
                         for (s, c), n in sorted(counts.items())],
        "assignments": assignment,
    }
    with open(args.out + ".summary.json", "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(json.dumps({k: report[k] for k in
                      ("runs", "frames", "relabel_delta_frames")}, indent=2))
    print("label deltas:")
    for row in report["relabel_delta"]:
        print("  %-30s %-12s -> %-12s %d" % (row["scenario"], row["from"],
                                             row["to"], row["frames"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
