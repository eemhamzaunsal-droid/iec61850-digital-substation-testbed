#!/usr/bin/env python3
"""Check heartbeat streams in a normal capture; does not certify BFP behavior."""
import argparse
import os
import statistics
import sys

from analyze import parse_goose_pcap


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-dir", required=True)
    args = parser.parse_args()
    expected = [
        ("enp0s3.10", "02:42:03:10:00:01", 0x8003, "BCU Pos"),
        ("enp0s3.20", "02:42:03:20:00:01", 0x8009, "BCU Status"),
        ("enp0s3.20", "02:42:02:20:00:01", 0x8005, "PROT Status"),
    ]
    failed = False
    for iface, mac, appid, name in expected:
        path = os.path.join(args.run_dir, "capture_" + iface + ".pcap")
        frames = sorted((f for f in parse_goose_pcap(path)
                         if f["src"].lower() == mac and f["appid"] == appid),
                        key=lambda f: f["t"])
        intervals = [(b["t"] - a["t"]) * 1000 for a, b in zip(frames, frames[1:])]
        same = all(a["st"] == b["st"] and a["values"] == b["values"]
                   and b["sq"] == a["sq"] + 1
                   for a, b in zip(frames, frames[1:]))
        ok = len(frames) >= 5 and same and all(700 <= d <= 1500 for d in intervals)
        print("%s: frames=%d median_interval_ms=%s stable_st_values_and_sq=%s %s" %
              (name, len(frames), round(statistics.median(intervals), 2) if intervals else "-",
               same, "PASS" if ok else "FAIL"))
        failed |= not ok
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
