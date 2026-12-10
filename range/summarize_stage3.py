#!/usr/bin/env python3
"""Build publication-oriented Stage 3 tables from archived evidence.

Inputs are the campaign journal, the built dataset, its split summary, and the
archived protection log. No new measurement is performed here.
"""
import argparse
import collections
import csv
import datetime
import json
import os
import re
import statistics
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LOG_PATTERN = re.compile(
    r"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+)\]\s+"
    r"\[(ALARM|BFP OK|BFP ALARM)\]\s+(.*)$")
WITHIN_PATTERN = re.compile(r"within (\d+)ms")

STAGE1_FIELDS = ["run_id", "scenario", "trial", "attack_frames",
                 "bcu_pos_frames", "latency_ms", "bcu_open", "success",
                 "attack_log_lines", "total_packets"]
STAGE2_FIELDS = ["run_id", "scenario", "mode", "trial", "control",
                 "injected_i_f1_max", "attack_frames", "mms_5000_ok",
                 "bcu_open_seen", "bcu_open_in_inject", "latency_ms",
                 "success", "total_packets"]

NOTES = {
    "normal_10s": "No attack. Ten baseline runs; no attack outcome to analyse.",
    "stage1_trip": ("Spoofed GOOSE trip (AppID 0x8001) sent directly to the "
                    "breaker. Breaker opened but protection logged no "
                    "OVERCURRENT alarm because the protection algorithm was "
                    "not the trip source."),
    "stage1_bfp": ("Spoofed BFP extended trip (AppID 0x8004) sent directly to "
                   "the breaker; no protection OVERCURRENT or BFP alarm."),
    "stage1_ctrl": ("Spoofed control command (AppID 0x8008) sent directly to "
                    "the breaker; no protection alarm."),
    "stage2_sv_trip": ("Five fake SV frames at 500 A. Protection logged "
                       "OVERCURRENT and BFP OK; 4/10 runs logged a second "
                       "OVERCURRENT alarm with no second BFP OK. Latency is "
                       "first fake SV frame to first BCU OPEN."),
    "stage2_mms_low": ("Threshold lowered to 50 A over MMS while load was "
                       "219.54 A. Latency is first MMS write frame to first "
                       "BCU OPEN and includes waiting for the next SV sample "
                       "(about 200 ms cadence), not an MMS round-trip time."),
    "stage2_mms_bypass": ("5000 A write acknowledged and 50 fake 400 A SV "
                          "frames injected; no BCU OPEN. Success requires "
                          "both conditions; latency is not defined."),
    "stage2_sv_trip_400a_control": ("Single positive control: 400 A fake SV "
                                    "injection with a 300 A threshold; "
                                    "train-only in the dataset split."),
}


def percentile(values, fraction):
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    weight = position - low
    return ordered[low] * (1 - weight) + ordered[high] * weight


def parse_log(path):
    events = []
    if not os.path.exists(path):
        return events
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            match = LOG_PATTERN.match(line.strip())
            if not match:
                continue
            when = datetime.datetime.fromisoformat(match.group(1))
            when = when.replace(tzinfo=datetime.timezone.utc)
            events.append((when, match.group(2), match.group(3)))
    return events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--results-dir", default=os.path.join(ROOT, "range", "results"))
    args = parser.parse_args()

    campaign_dir = args.campaign
    journal = json.load(open(os.path.join(campaign_dir, "campaign.json"),
                             encoding="utf-8"))
    entries = journal["runs"]
    dataset = os.path.join(campaign_dir, "dataset.csv")
    dataset_summary = json.load(open(dataset + ".summary.json", encoding="utf-8"))
    split_of = dataset_summary["assignments"]
    events = parse_log(os.path.join(campaign_dir, "protection_ied.log"))

    by_scenario = collections.defaultdict(list)
    for entry in entries:
        by_scenario[entry["scenario"]].append(entry)

    windows = {}
    earliest = None
    for entry in entries:
        run_dir = entry["directories"][0]
        manifest = json.load(open(os.path.join(run_dir, "manifest.json"),
                                  encoding="utf-8"))
        start = datetime.datetime.fromtimestamp(manifest["t0_ns"] / 1e9,
                                                datetime.timezone.utc)
        end = start + datetime.timedelta(
            seconds=manifest["duration_sensor_actual_s"] + 1.0)
        windows[manifest["run_id"]] = (start, end)
        earliest = start if earliest is None else min(earliest, start)

    scenario_events = collections.defaultdict(lambda: {
        "alarm_runs": set(), "alarm_events": 0,
        "ok_runs": set(), "ok_events": 0, "ok_ms": [],
        "alarm_events_bfp": 0,
    })
    for entry in entries:
        run_id = json.load(open(os.path.join(entry["directories"][0],
                                             "manifest.json"),
                                encoding="utf-8"))["run_id"]
        start, end = windows[run_id]
        stats = scenario_events[entry["scenario"]]
        for when, kind, text in events:
            if not start <= when <= end:
                continue
            if kind == "ALARM":
                stats["alarm_runs"].add(run_id)
                stats["alarm_events"] += 1
            elif kind == "BFP OK":
                stats["ok_runs"].add(run_id)
                stats["ok_events"] += 1
                match = WITHIN_PATTERN.search(text)
                if match:
                    stats["ok_ms"].append(int(match.group(1)))
            elif kind == "BFP ALARM":
                stats["alarm_events_bfp"] += 1
    pre_campaign = sum(1 for when, _, _ in events if when < earliest)

    os.makedirs(args.results_dir, exist_ok=True)

    stage1_rows = []
    stage2_rows = []
    summary_rows = []
    bfp_rows = []
    for scenario in sorted(by_scenario):
        rows = by_scenario[scenario]
        analyses = [r["analysis"] for r in rows if r.get("analysis")]
        latencies = [a["latency_ms"] for a in analyses
                     if a.get("latency_ms") is not None]
        successes = sum(1 for a in analyses if a.get("success"))
        stats = scenario_events[scenario]
        bfp_ms = stats["ok_ms"]
        stage = ("baseline" if scenario == "normal_10s"
                 else "stage1" if scenario.startswith("stage1_")
                 else "stage2")
        summary_rows.append({
            "campaign": journal.get("name"),
            "stage": stage,
            "scenario": scenario,
            "mode": ",".join(sorted({a.get("mode") for a in analyses
                                    if a.get("mode")})),
            "runs": len(rows),
            "analysed_runs": len(analyses),
            "successes": successes,
            "success_rate": round(successes / len(analyses), 4) if analyses else "",
            "latency_mean_ms": round(statistics.mean(latencies), 3) if latencies else "",
            "latency_median_ms": round(statistics.median(latencies), 3) if latencies else "",
            "latency_min_ms": round(min(latencies), 3) if latencies else "",
            "latency_max_ms": round(max(latencies), 3) if latencies else "",
            "latency_p95_ms": round(percentile(latencies, .95), 3) if latencies else "",
            "overcurrent_alarm_runs": len(stats["alarm_runs"]),
            "overcurrent_alarms": stats["alarm_events"],
            "bfp_ok_runs": len(stats["ok_runs"]),
            "bfp_ok_events": stats["ok_events"],
            "bfp_alarm_events": stats["alarm_events_bfp"],
            "bfp_ok_median_ms": round(statistics.median(bfp_ms), 3) if bfp_ms else "",
            "notes": NOTES.get(scenario, ""),
        })
        bfp_rows.append({
            "scenario": scenario, "runs": len(rows),
            "overcurrent_alarm_runs": len(stats["alarm_runs"]),
            "overcurrent_alarms": stats["alarm_events"],
            "bfp_ok_runs": len(stats["ok_runs"]),
            "bfp_ok_events": stats["ok_events"],
            "bfp_alarm_events": stats["alarm_events_bfp"],
            "bfp_ok_min_ms": min(bfp_ms) if bfp_ms else "",
            "bfp_ok_median_ms": round(statistics.median(bfp_ms), 3) if bfp_ms else "",
            "bfp_ok_max_ms": max(bfp_ms) if bfp_ms else "",
            "notes": NOTES.get(scenario, ""),
        })
        if scenario.startswith("stage1_"):
            for entry in rows:
                analysis = entry.get("analysis") or {}
                stage1_rows.append({key: analysis.get(key, "")
                                    for key in STAGE1_FIELDS})
        elif scenario.startswith("stage2_"):
            for entry in rows:
                analysis = entry.get("analysis") or {}
                stage2_rows.append({key: analysis.get(key, "")
                                    for key in STAGE2_FIELDS})

    stage1_rows.sort(key=lambda row: row["run_id"])
    stage2_rows.sort(key=lambda row: row["run_id"])

    with open(os.path.join(args.results_dir, "stage3_stage1.csv"), "w",
              newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=STAGE1_FIELDS)
        writer.writeheader()
        writer.writerows(stage1_rows)

    with open(os.path.join(args.results_dir, "stage3_stage2.csv"), "w",
              newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=STAGE2_FIELDS)
        writer.writeheader()
        writer.writerows(stage2_rows)

    summary_fields = ["campaign", "stage", "scenario", "mode", "runs",
                      "analysed_runs", "successes", "success_rate",
                      "latency_mean_ms", "latency_median_ms", "latency_min_ms",
                      "latency_max_ms", "latency_p95_ms",
                      "overcurrent_alarm_runs", "overcurrent_alarms",
                      "bfp_ok_runs", "bfp_ok_events", "bfp_alarm_events",
                      "bfp_ok_median_ms", "notes"]
    with open(os.path.join(args.results_dir, "stage3_summary.csv"), "w",
              newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=summary_fields)
        writer.writeheader()
        writer.writerows(summary_rows)

    bfp_fields = ["scenario", "runs", "overcurrent_alarm_runs",
                  "overcurrent_alarms", "bfp_ok_runs", "bfp_ok_events",
                  "bfp_alarm_events", "bfp_ok_min_ms", "bfp_ok_median_ms",
                  "bfp_ok_max_ms", "notes"]
    with open(os.path.join(args.results_dir, "stage3_bfp.csv"), "w",
              newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=bfp_fields)
        writer.writeheader()
        writer.writerows(bfp_rows)

    label_counts = collections.defaultdict(collections.Counter)
    with open(dataset, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            label_counts[row["run_id"]][row["label"]] += 1
    scenario_of = {}
    for entry in entries:
        manifest = json.load(open(os.path.join(entry["directories"][0],
                                               "manifest.json"),
                                  encoding="utf-8"))
        scenario_of[manifest["run_id"]] = entry["scenario"]
    split_rows = []
    for run_id in sorted(label_counts):
        counts = label_counts[run_id]
        split_rows.append({
            "run_id": run_id,
            "scenario": scenario_of[run_id],
            "split": split_of.get(run_id, ""),
            "frames": sum(counts.values()),
            "NORMAL": counts.get("NORMAL", 0),
            "ATTACK": counts.get("ATTACK", 0),
            "REACTION": counts.get("REACTION", 0),
            "ATTACKER_ACTIVITY": counts.get("ATTACKER_ACTIVITY", 0),
            "UNCERTAIN": counts.get("UNCERTAIN", 0),
        })
    with open(os.path.join(args.results_dir, "stage3_splits.csv"), "w",
              newline="", encoding="utf-8") as fh:
        fields = ["run_id", "scenario", "split", "frames", "NORMAL", "ATTACK",
                  "REACTION", "ATTACKER_ACTIVITY", "UNCERTAIN"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(split_rows)

    report = {
        "campaign": journal.get("name"),
        "runs": len(entries),
        "events_in_log": len(events),
        "pre_campaign_events": pre_campaign,
        "outputs": ["stage3_stage1.csv", "stage3_stage2.csv",
                    "stage3_summary.csv", "stage3_bfp.csv",
                    "stage3_splits.csv"],
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
