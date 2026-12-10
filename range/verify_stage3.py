#!/usr/bin/env python3
"""Independent integrity and heartbeat checks for a Stage 3 campaign.

Reads the campaign journal, every run directory, the built dataset, and writes
machine-readable results. It does not modify captures or labels.
"""
import argparse
import collections
import csv
import importlib.util
import json
import os
import statistics
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "range"))
from analyze import parse_goose_pcap  # noqa: E402

EXPECTED_STREAMS = (
    ("enp0s3.10", "02:42:03:10:00:01", 0x8003, "bcu_pos"),
    ("enp0s3.20", "02:42:02:20:00:01", 0x8005, "prot_status"),
    ("enp0s3.20", "02:42:03:20:00:01", 0x8009, "bcu_status"),
)

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e6),
    b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9),
    b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def pcap_packet_count(path):
    with open(path, "rb") as fh:
        header = fh.read(24)
        if len(header) < 24 or header[:4] not in PCAP_MAGIC:
            raise ValueError("not a classic pcap: " + path)
        endian, _ = PCAP_MAGIC[header[:4]]
        count = 0
        while True:
            record = fh.read(16)
            if len(record) < 16:
                break
            _ts, _frac, incl, _orig = struct.unpack(endian + "IIII", record)
            fh.seek(incl, 1)
            count += 1
    return count


def load_module(name):
    path = os.path.join(ROOT, "range", name + ".py")
    spec = importlib.util.spec_from_file_location(name + "_verify", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify_heartbeat(frames_by_iface, mac, appid):
    """Validate one GOOSE stream.

    A state change is published immediately and may be followed at once by an
    extra frame with the same stNum (sqNum 0 -> 1). Those follow-ups are not
    heartbeat intervals; only same-st pairs after sqNum 0 define the cadence.
    """
    frames = [f for f in frames_by_iface
              if f["src"].lower() == mac and f["appid"] == appid]
    frames.sort(key=lambda f: f["t"])
    errors = []
    periodic = []
    short_followups = 0
    st_changes = 0
    if len(frames) < 5:
        errors.append("only %d frames" % len(frames))
    for previous, current in zip(frames, frames[1:]):
        delta_ms = (current["t"] - previous["t"]) * 1000.0
        if current["st"] < previous["st"]:
            errors.append("stNum decreased %d -> %d"
                          % (previous["st"], current["st"]))
        if current["st"] == previous["st"]:
            if current["values"] != previous["values"]:
                errors.append("data changed without stNum increment")
            if (previous["sq"] + 1) % (2 ** 32) != current["sq"]:
                errors.append("sqNum %d -> %d" % (previous["sq"], current["sq"]))
            if delta_ms < 500:
                if previous["sq"] == 0:
                    short_followups += 1
                else:
                    errors.append("unexpected short interval %.1f ms" % delta_ms)
            else:
                periodic.append(delta_ms)
        else:
            st_changes += 1
            if current["sq"] != 0:
                errors.append("sqNum not reset at stNum change (%d)" % current["sq"])
    median = statistics.median(periodic) if periodic else None
    if periodic:
        if min(periodic) < 400:
            errors.append("periodic interval below 400 ms: %.1f" % min(periodic))
        if max(periodic) > 2000:
            errors.append("periodic interval above 2000 ms: %.1f" % max(periodic))
        if not 800 <= median <= 1300:
            errors.append("median periodic interval %.1f ms" % median)
    else:
        errors.append("no periodic heartbeat intervals")
    return {
        "frames": len(frames),
        "median_interval_ms": round(median, 3) if median is not None else None,
        "min_interval_ms": round(min(periodic), 3) if periodic else None,
        "max_interval_ms": round(max(periodic), 3) if periodic else None,
        "st_changes": st_changes,
        "short_followups": short_followups,
        "ok": not errors,
        "errors": errors,
    }


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    position = (len(ordered) - 1) * fraction
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    weight = position - low
    return ordered[low] * (1 - weight) + ordered[high] * weight


def latency_summary(rows):
    values = [r["analysis"]["latency_ms"] for r in rows
              if r.get("analysis") and r["analysis"].get("latency_ms") is not None]
    successes = sum(1 for r in rows if r.get("analysis") and r["analysis"].get("success"))
    return {
        "runs": len(rows),
        "successes": successes,
        "success_rate": round(successes / len(rows), 4) if rows else None,
        "latency_mean_ms": round(statistics.mean(values), 3) if values else None,
        "latency_median_ms": round(statistics.median(values), 3) if values else None,
        "latency_min_ms": round(min(values), 3) if values else None,
        "latency_max_ms": round(max(values), 3) if values else None,
        "latency_p95_ms": round(percentile(values, 0.95), 3) if values else None,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--campaign", required=True,
                        help="Campaign directory under runs/_stage3.")
    parser.add_argument("--dataset", default=None,
                        help="Dataset CSV; defaults to <campaign>/dataset.csv.")
    parser.add_argument("--results-dir", default=os.path.join(ROOT, "range", "results"))
    args = parser.parse_args()

    campaign_dir = args.campaign
    journal_path = os.path.join(campaign_dir, "campaign.json")
    journal = json.load(open(journal_path, encoding="utf-8"))
    if not journal.get("complete"):
        raise SystemExit("campaign is not marked complete")
    entries = journal["runs"]
    build_dataset = load_module("build_dataset")
    stage1_analyzer = load_module("analyze")
    stage2_analyzer = load_module("analyze_stage2")
    analysis_keys = {
        "stage1": ("attack_frames", "bcu_pos_frames", "latency_ms",
                   "bcu_open", "success"),
        "stage2": ("mode", "attack_frames", "latency_ms", "success",
                   "mms_5000_ok", "bcu_open_in_inject", "injected_i_f1_max"),
    }

    run_ids = set()
    run_records = []
    heartbeat_records = []
    failures = []
    analysis_recomputed = 0
    analysis_mismatches = []
    pcap_total = 0

    for entry in entries:
        scenario = entry["scenario"]
        trial = entry["trial"]
        if entry.get("returncode") != 0 or len(entry.get("directories", [])) != 1:
            failures.append("%s t%d: bad journal entry" % (scenario, trial))
            continue
        run_dir = entry["directories"][0]
        record = {"run_id": None, "scenario": scenario, "trial": trial,
                  "directory": run_dir, "errors": []}
        try:
            manifest = json.load(open(os.path.join(run_dir, "manifest.json"),
                                      encoding="utf-8"))
            with open(os.path.join(run_dir, "scenario.json"), encoding="utf-8") as fh:
                embedded = json.load(fh)
            run_id = manifest["run_id"]
            record["run_id"] = run_id
            if run_id in run_ids:
                record["errors"].append("duplicate run_id")
            run_ids.add(run_id)
            if manifest.get("scenario") != scenario:
                record["errors"].append("manifest scenario mismatch")
            if embedded.get("name") != scenario:
                record["errors"].append("embedded scenario mismatch")
            if manifest.get("sensor_total_packets") != manifest.get("timestamp_kernel", 0) + \
                    manifest.get("timestamp_userspace", 0):
                record["errors"].append("kernel/userspace timestamp total mismatch")

            pcap_sum = 0
            for iface, info in sorted(manifest.get("sensor_counts", {}).items()):
                path = os.path.join(run_dir, "capture_%s.pcap" % iface)
                count = pcap_packet_count(path)
                pcap_sum += count
                if count != info.get("packets"):
                    record["errors"].append(
                        "%s pcap=%d manifest=%d" % (iface, count, info.get("packets")))
            pcap_total += pcap_sum
            if pcap_sum != manifest["sensor_total_packets"]:
                record["errors"].append(
                    "pcap sum=%d manifest total=%d"
                    % (pcap_sum, manifest["sensor_total_packets"]))

            _, frames, labels = build_dataset.read_run(run_dir)
            record["frames"] = len(frames)
            if len(frames) != manifest["sensor_total_packets"]:
                record["errors"].append("feature/label count mismatch")
            if manifest.get("label_returncode") != 0:
                record["errors"].append("label.py returncode != 0")
            if manifest.get("error"):
                record["errors"].append("manifest error: %s" % manifest["error"])

            frames_by_iface = []
            for iface in ("enp0s3.10", "enp0s3.20"):
                frames_by_iface.extend(parse_goose_pcap(
                    os.path.join(run_dir, "capture_%s.pcap" % iface)))
            beats = {}
            for iface, mac, appid, name in EXPECTED_STREAMS:
                beats[name] = verify_heartbeat(frames_by_iface, mac, appid)
                if not beats[name]["ok"]:
                    record["errors"].extend(
                        ["heartbeat %s: %s" % (name, error)
                         for error in beats[name]["errors"]])
            record["heartbeat"] = beats
            if scenario.startswith("stage1_") or scenario.startswith("stage2_"):
                stage = "stage1" if scenario.startswith("stage1_") else "stage2"
                analyzer = stage1_analyzer if stage == "stage1" else stage2_analyzer
                limit = 200.0 if stage == "stage1" else 500.0
                actual = analyzer.analyze_run(run_dir, limit)
                record["recomputed_analysis"] = actual
                analysis_recomputed += 1
                saved = entry.get("analysis") or {}
                for key in analysis_keys[stage]:
                    left, right = saved.get(key), actual.get(key)
                    if isinstance(left, float) or isinstance(right, float):
                        same = (left is not None and right is not None
                                and abs(float(left) - float(right)) <= 0.001)
                    else:
                        same = left == right
                    if not same:
                        record["errors"].append(
                            "analysis %s: journal=%r recomputed=%r"
                            % (key, left, right))
                        analysis_mismatches.append(
                            "%s %s: journal=%r recomputed=%r"
                            % (run_id, key, left, right))
            heartbeat_records.append({"run_id": run_id, "scenario": scenario,
                                      "trial": trial, **{
                                          key: value for key, value in beats.items()}})
        except Exception as exc:  # noqa: BLE001 - report, do not hide failures
            record["errors"].append("exception: %s" % exc)
        record["integrity_ok"] = not record["errors"]
        if record["errors"]:
            failures.append("%s t%d: %s" % (scenario, trial, "; ".join(record["errors"])))
        run_records.append(record)

    # Dataset cross-check.
    dataset_path = args.dataset or os.path.join(campaign_dir, "dataset.csv")
    summary_path = dataset_path + ".summary.json"
    dataset_errors = []
    dataset_counts = collections.Counter()
    run_rows = collections.Counter()
    split_labels = collections.Counter()
    control_split = None
    with open(dataset_path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        missing = set(("run_id", "split", "label", "scenario")) - set(reader.fieldnames or [])
        if missing:
            dataset_errors.append("missing columns: %s" % ", ".join(sorted(missing)))
        for row in reader:
            dataset_counts[row["run_id"]] += 1
            run_rows[(row["split"], row["run_id"])] += 1
            split_labels[(row["split"], row["label"])] += 1
            if row["scenario"] == "stage2_sv_trip_400a_control":
                control_split = row["split"]
    if set(dataset_counts) != run_ids:
        dataset_errors.append("dataset run_ids differ from campaign journal")
    if control_split != "train":
        dataset_errors.append("400 A control is not train-only")
    if os.path.exists(summary_path):
        saved = json.load(open(summary_path, encoding="utf-8"))
        expected_labels = {(item["split"], item["label"]): item["count"]
                           for item in saved.get("split_labels", [])}
        if dict(split_labels) != expected_labels:
            dataset_errors.append("dataset label counts differ from summary")
        expected_assignments = saved.get("assignments", {})
        for run_id, split in expected_assignments.items():
            splits = {s for (s, r) in run_rows if r == run_id}
            if splits != {split}:
                dataset_errors.append("split assignment mismatch for " + run_id)
    else:
        dataset_errors.append("dataset summary missing")
    dataset_report = {
        "rows": sum(dataset_counts.values()),
        "runs": len(dataset_counts),
        "labels": [{"split": s, "label": l, "count": n}
                   for (s, l), n in sorted(split_labels.items())],
        "control_split": control_split,
        "ok": not dataset_errors,
        "errors": dataset_errors,
    }

    # Latency aggregates from the journal analyses.
    groups = collections.defaultdict(list)
    for entry in entries:
        groups[entry["scenario"]].append(entry)
    group_rows = []
    for scenario in sorted(groups):
        rows = groups[scenario]
        analysis_rows = [r for r in rows if r.get("analysis")]
        summary = latency_summary(analysis_rows)
        modes = sorted({r["analysis"].get("mode") for r in analysis_rows
                        if r["analysis"].get("mode")})
        summary["runs"] = len(rows)
        group_rows.append({
            "scenario": scenario,
            "mode": ",".join(modes),
            "analysed_runs": len(analysis_rows),
            **summary,
        })

    # Per-run table.
    split_of = {}
    if os.path.exists(summary_path):
        split_of = json.load(open(summary_path, encoding="utf-8")).get("assignments", {})
    os.makedirs(args.results_dir, exist_ok=True)
    runs_csv = os.path.join(args.results_dir, "stage3_runs.csv")
    with open(runs_csv, "w", newline="", encoding="utf-8") as fh:
        fields = ["run_id", "scenario", "trial", "split", "frames",
                  "attack_frames", "latency_ms", "success", "integrity_ok"]
        for _, _, _, name in EXPECTED_STREAMS:
            fields.extend([name + "_frames", name + "_median_ms",
                           name + "_st_changes", name + "_short_followups"])
        fields.append("errors")
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for record in run_records:
            analysis = next((e.get("analysis") for e in entries
                             if e["scenario"] == record["scenario"]
                             and e["trial"] == record["trial"]), None) or {}
            row = {
                "run_id": record.get("run_id"),
                "scenario": record["scenario"],
                "trial": record["trial"],
                "split": split_of.get(record.get("run_id"), ""),
                "frames": record.get("frames", ""),
                "attack_frames": analysis.get("attack_frames", ""),
                "latency_ms": analysis.get("latency_ms", ""),
                "success": analysis.get("success", ""),
                "integrity_ok": record["integrity_ok"],
                "errors": "; ".join(record["errors"]),
            }
            for _, _, _, name in EXPECTED_STREAMS:
                beat = record.get("heartbeat", {}).get(name, {})
                row[name + "_frames"] = beat.get("frames", "")
                row[name + "_median_ms"] = beat.get("median_interval_ms", "")
                row[name + "_st_changes"] = beat.get("st_changes", "")
                row[name + "_short_followups"] = beat.get("short_followups", "")
            writer.writerow(row)

    summary_csv = os.path.join(args.results_dir, "stage3_summary.csv")
    with open(summary_csv, "w", newline="", encoding="utf-8") as fh:
        fields = ["scenario", "mode", "runs", "analysed_runs", "successes",
                  "success_rate", "latency_mean_ms", "latency_median_ms",
                  "latency_min_ms", "latency_max_ms", "latency_p95_ms"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(group_rows)

    heartbeat_csv = os.path.join(args.results_dir, "stage3_heartbeat.csv")
    with open(heartbeat_csv, "w", newline="", encoding="utf-8") as fh:
        fields = ["run_id", "scenario", "trial", "stream", "frames",
                  "median_interval_ms", "min_interval_ms", "max_interval_ms",
                  "st_changes", "short_followups", "ok", "errors"]
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for record in heartbeat_records:
            for _, _, _, name in EXPECTED_STREAMS:
                beat = record[name]
                writer.writerow({
                    "run_id": record["run_id"], "scenario": record["scenario"],
                    "trial": record["trial"], "stream": name,
                    "frames": beat["frames"],
                    "median_interval_ms": beat["median_interval_ms"],
                    "min_interval_ms": beat["min_interval_ms"],
                    "max_interval_ms": beat["max_interval_ms"],
                    "st_changes": beat["st_changes"],
                    "short_followups": beat["short_followups"],
                    "ok": beat["ok"], "errors": "; ".join(beat["errors"]),
                })

    heartbeat_summary = {}
    for _, _, _, name in EXPECTED_STREAMS:
        values = [r[name] for r in heartbeat_records]
        heartbeat_summary[name] = {
            "runs": len(values),
            "ok": sum(1 for v in values if v["ok"]),
            "min_frames": min(v["frames"] for v in values),
            "max_frames": max(v["frames"] for v in values),
            "min_median_ms": min(v["median_interval_ms"] for v in values
                                 if v["median_interval_ms"] is not None),
            "max_median_ms": max(v["median_interval_ms"] for v in values
                                 if v["median_interval_ms"] is not None),
            "st_change_runs": sum(1 for v in values if v["st_changes"]),
            "short_followups": sum(v["short_followups"] for v in values),
        }

    report = {
        "campaign": journal.get("name"),
        "runs": len(entries),
        "pcap_packets": pcap_total,
        "analysis_recomputed": analysis_recomputed,
        "analysis_mismatches": analysis_mismatches,
        "integrity_failures": failures,
        "integrity_ok": not failures,
        "dataset": dataset_report,
        "heartbeat": heartbeat_summary,
        "scenario_summaries": group_rows,
        "outputs": {"runs": runs_csv, "summary": summary_csv,
                    "heartbeat": heartbeat_csv},
    }
    report_path = os.path.join(campaign_dir, "verification.json")
    with open(report_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    print(json.dumps(report, indent=2))
    return 0 if not failures and dataset_report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
