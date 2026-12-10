#!/usr/bin/env python3
"""Run a new heartbeat campaign without moving or overwriting prior runs."""
import argparse
import datetime
import glob
import importlib.util
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCENARIOS = ("normal_10s", "stage1_trip", "stage1_bfp", "stage1_ctrl",
             "stage2_sv_trip", "stage2_mms_low", "stage2_mms_bypass")


def load_analyzer(filename):
    spec = importlib.util.spec_from_file_location(filename, os.path.join(ROOT, "range", filename + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_heartbeat():
    for container in ("protection_ied", "breaker_ied"):
        result = subprocess.run(
            ["docker", "inspect", "-f", "{{range .Config.Env}}{{println .}}{{end}}", container],
            check=True, text=True, stdout=subprocess.PIPE)
        if "GOOSE_HEARTBEAT_MS=1000" not in result.stdout.splitlines():
            raise RuntimeError(container + ": GOOSE_HEARTBEAT_MS is not 1000")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--name", required=True,
                    help="New campaign ID; files are written under runs/_stage3/<name>.")
    args = ap.parse_args()
    if args.trials < 1 or not args.name.replace("-", "").replace("_", "").isalnum():
        ap.error("invalid trials or campaign name")
    os.chdir(ROOT)
    check_heartbeat()
    outdir = os.path.join("runs", "_stage3", args.name)
    os.makedirs(outdir, exist_ok=False)
    campaign = {"name": args.name, "heartbeat_ms": 1000, "runs": [], "complete": False}
    journal = os.path.join(outdir, "campaign.json")

    def save():
        with open(journal, "w", encoding="utf-8") as fh:
            json.dump(campaign, fh, indent=2)

    save()
    stage1_analyzer = load_analyzer("analyze")
    stage2_analyzer = load_analyzer("analyze_stage2")
    plan = [(scenario, trial) for scenario in SCENARIOS
            for trial in range(1, args.trials + 1)]
    plan.append(("stage2_sv_trip_400a_control", 1))
    for scenario, trial in plan:
        pattern = os.path.join("runs", scenario + "_t" + str(trial) + "_*")
        before = set(glob.glob(pattern))
        command = [sys.executable, "range/run_campaign.py", "--scenario",
                   "range/scenarios/" + scenario + ".json", "--trial", str(trial)]
        print("Running", scenario, trial, flush=True)
        result = subprocess.run(command)
        added = set(glob.glob(pattern)) - before
        entry = {"scenario": scenario, "trial": trial, "returncode": result.returncode,
                 "directories": sorted(added)}
        campaign["runs"].append(entry)
        save()
        if result.returncode != 0 or len(added) != 1:
            print("Stopped: run failed or output directory is ambiguous.", file=sys.stderr)
            return 1
        run_dir = entry["directories"][0]
        if scenario.startswith("stage1_"):
            entry["analysis"] = stage1_analyzer.analyze_run(run_dir, 200.0)
        elif scenario.startswith("stage2_"):
            entry["analysis"] = stage2_analyzer.analyze_run(run_dir, 500.0)
        save()
        if "analysis" in entry and not entry["analysis"].get("success"):
            print("Stopped: attack outcome did not pass the analyzer.", file=sys.stderr)
            return 1
    campaign["complete"] = True
    campaign["finished"] = datetime.datetime.now().astimezone().isoformat()
    save()
    cmd = [sys.executable, "range/build_dataset.py",
           "--out", os.path.join(outdir, "dataset.csv")]
    for entry in campaign["runs"]:
        cmd.extend(["--run-dir", entry["directories"][0]])
    return subprocess.run(cmd).returncode


if __name__ == "__main__":
    sys.exit(main())
