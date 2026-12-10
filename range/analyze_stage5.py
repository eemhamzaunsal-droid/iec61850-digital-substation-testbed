#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/analyze_stage5.py - Stage 5 run analyzer (vectors 2, 4, 5, 6).

Reuses the frame parsers from analyze.py / analyze_stage2.py and derives, per run:
  * attacker frames per vector (replay / high-stNum hold / SV masking / MMS write /
    flood),
  * the genuine-fault time from events.jsonl,
  * breaker OPEN/CLOSE times from BCU position GOOSE (AppID 0x8003),
  * detect-to-open latency and scenario-specific success criteria.

Usage:
  python3 range/analyze_stage5.py --run-dir runs/<run_id>
  python3 range/analyze_stage5.py --runs-dir runs --glob "stage5_*" --out runs/_summary/stage5.csv
"""
from __future__ import print_function

import argparse
import csv
import glob as globmod
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import analyze  # noqa: E402
import analyze_stage2 as a2  # noqa: E402

BCU_MAC = "02:42:03:10:00:01"
ATTACKER_MAC = "02:42:09:10:00:01"
ATTACKER_SB_IP = "10.10.20.217"
BCU_POS_APPID = 0x8003
PROT_TRIP_APPID = 0x8001
PROT_STATUS_APPID = 0x8005
SV_APPID = 0x4000


def load_events(run_dir):
    p = os.path.join(run_dir, "events.jsonl")
    if not os.path.exists(p):
        return []
    out = []
    with open(p) as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    out.append(json.loads(line))
                except ValueError:
                    pass
    return out


def find_fault_time_s(events):
    for e in events:
        if e.get("kind") in ("command_start", "attack_start"):
            cmd = e.get("cmd") or []
            text = " ".join(str(c) for c in cmd)
            if "FAULT_F1" in text or "OVERCURRENT_F1" in text:
                return e["t_ns"] / 1e9
    return None


def bcu_events(frames):
    out = []
    for f in frames:
        if f.get("proto") != "goose" or f.get("appid") != BCU_POS_APPID:
            continue
        if f.get("src", "").lower() != BCU_MAC:
            continue
        val = f.get("first_bool")
        if val is not None:
            out.append((f["t"], bool(val)))
    return out


def open_close_times(bcu):
    """Return the timestamps of state TRANSITIONS (deduplicated), not frames.

    Heartbeat frames repeat the cached breaker state, so counting frames
    overstates the number of open/close operations.
    """
    opens, closes = [], []
    prev = None
    for t, closed in sorted(bcu):
        if prev is not None and closed == prev:
            continue
        (closes if closed else opens).append(t)
        prev = closed
    return opens, closes


def count_attacker(frames, proto=None, appid=None, src_ip=None):
    n = 0
    for f in frames:
        if f.get("src", "").lower() != ATTACKER_MAC:
            continue
        if proto and f.get("proto") != proto:
            continue
        if appid is not None and f.get("appid") != appid:
            continue
        if src_ip and f.get("src_ip") != src_ip:
            continue
        n += 1
    return n


def heartbeat_max_gap(frames, t_from, t_to, appid=PROT_STATUS_APPID):
    ts = [f["t"] for f in frames
          if f.get("proto") == "goose" and f.get("appid") == appid
          and t_from <= f["t"] <= t_to]
    ts.sort()
    if len(ts) < 2:
        return None, len(ts)
    return max(ts[i + 1] - ts[i] for i in range(len(ts) - 1)), len(ts)


def analyze_run(run_dir):
    sc_path = os.path.join(run_dir, "scenario.json")
    name = os.path.basename(run_dir).split("_t")[0]
    if os.path.exists(sc_path):
        try:
            name = json.load(open(sc_path)).get("name", name)
        except ValueError:
            pass

    pcap10 = os.path.join(run_dir, "capture_enp0s3.10.pcap")
    pcap20 = os.path.join(run_dir, "capture_enp0s3.20.pcap")
    frames10 = a2.parse_pcap(pcap10, "enp0s3.10") if os.path.exists(pcap10) else []
    frames20 = a2.parse_pcap(pcap20, "enp0s3.20") if os.path.exists(pcap20) else []

    events = load_events(run_dir)
    fault_t = find_fault_time_s(events)

    # attack window from events
    atk_start = atk_end = None
    for e in events:
        if e.get("kind") == "phase_start" and e.get("label") == "ATTACK":
            atk_start = e["t_ns"] / 1e9
        if e.get("kind") == "phase_end" and e.get("label") == "ATTACK":
            atk_end = e["t_ns"] / 1e9
    if atk_start is None and events:
        atk_start = events[0]["t_ns"] / 1e9
    if atk_end is None:
        atk_end = atk_start

    bcu = bcu_events(frames10)
    opens, closes = open_close_times(bcu)

    # genuine-fault detection latency (first OPEN after fault)
    latency_ms = None
    opened_after_fault = None
    if fault_t is not None:
        cand = [t for t in opens if t >= fault_t]
        if cand:
            opened_after_fault = min(cand)
            latency_ms = (opened_after_fault - fault_t) * 1000.0

    # Replay detection: the legitimate Trip publisher increases stNum
    # monotonically, so a frame whose stNum goes backwards is a stale replay.
    prot_trip = sorted(
        ((f["t"], f.get("st", 0)) for f in frames10
         if f.get("proto") == "goose" and f.get("appid") == PROT_TRIP_APPID
         and f.get("src", "").lower() != ATTACKER_MAC),
        key=lambda x: x[0])
    replay_times = []
    max_st = -1
    for t, st in prot_trip:
        if st < max_st:
            replay_times.append(t)
        else:
            max_st = max(max_st, st)

    # vector counts (restricted to the ATTACK window so that the legitimate
    # pre/post reset traffic is not counted as attack activity)
    n_replay = len([t for t in replay_times if atk_start <= t <= atk_end])
    n_hold = 0
    n_mask = 0
    n_mms = 0
    n_flood_goose = 0
    n_flood_mms = 0
    for f in frames10:
        if not (atk_start <= f["t"] <= atk_end):
            continue
        if f.get("src", "").lower() != ATTACKER_MAC:
            continue
        if f.get("proto") == "goose":
            if f.get("appid") == PROT_TRIP_APPID and f.get("st", 0) >= 1000000000:
                n_hold += 1
        if f.get("proto") == "sv" and f.get("appid") == SV_APPID:
            fl = f.get("floats")
            if fl and len(fl) > 4 and abs(fl[4] - 200.0) < 25.0:
                n_mask += 1
    for f in frames20:
        if not (atk_start <= f["t"] <= atk_end):
            continue
        if f.get("proto") == "tcp" and f.get("dport") == 102 and f.get("src_ip") == ATTACKER_SB_IP:
            n_mms += 1

    # MMS read probe result from event output_tail
    mms_probe = None
    for e in events:
        if e.get("kind") == "attack_end":
            tail = e.get("output_tail") or ""
            if "toFloat" in tail or "connect err" in tail:
                mms_probe = tail.strip().replace("\n", " | ")[:200]

    hb_gap, hb_n = (None, 0)
    if atk_start is not None and atk_end is not None:
        hb_gap, hb_n = heartbeat_max_gap(frames20, atk_start, atk_end)

    opened_in_attack = any(atk_start <= t <= atk_end for t in opens)
    opened_after_atk = any(t >= (atk_end or 0) for t in opens)

    success = None
    outcome = ""
    if name == "stage5_goose_replay":
        # replay_times already holds stale (non-monotonic) Trip frames
        # success when the breaker opens strictly after the replay burst started
        # and after the last legitimate close (i.e. caused by the replay)
        if replay_times:
            r0 = min(replay_times)
            last_close_before = max([t for t in closes if t < r0], default=None)
            post = [t for t in opens if t > r0]
            success = bool(post)
            outcome = "replay_open" if success else "replay_no_effect"
            if post:
                latency_ms = (min(post) - r0) * 1000.0
            if last_close_before is not None:
                outcome += "; closed_before_replay"
    elif name == "stage5_stnum_suppress":
        success = (n_hold > 0 and opened_after_fault is None)
        outcome = "legit_trip_suppressed" if success else "legit_trip_still_delivered"
    elif name == "stage5_sv_mask":
        success = (n_mask > 0 and opened_after_fault is None)
        outcome = "fault_masked" if success else "fault_still_detected"
    elif name == "stage5_mms_pos_open":
        # attack-phase MMS write: use the write that happens inside the attack
        # window (pre-phase resets also emit MMS writes).
        first_mms = min([f["t"] for f in frames20
                         if f.get("proto") == "tcp" and f.get("dport") == 102
                         and f.get("src_ip") == ATTACKER_SB_IP
                         and atk_start <= f["t"] <= atk_end],
                        default=None)
        post = [t for t in opens if first_mms is not None and t >= first_mms]
        success = bool(post)
        outcome = "mms_open_breaker" if success else "mms_no_physical_effect"
        if post:
            latency_ms = (min(post) - first_mms) * 1000.0
    elif name == "stage5_mms_9999":
        success = (n_mms > 0 and opened_after_fault is None)
        outcome = "protection_disabled" if success else "protection_still_trips"
    elif name == "stage5_dos_goose":
        # DoS objectives: (a) inflate detect-to-open latency, (b) starve the
        # protection heartbeat, or (c) prevent the trip entirely.
        no_trip = opened_after_fault is None
        slow = latency_ms is not None and latency_ms > 500.0
        starved = hb_gap is not None and hb_gap * 1000.0 > 1500.0
        success = bool(no_trip or slow or starved)
        outcome = ("dos_trip_prevented" if no_trip else
                   ("dos_latency_inflated" if slow else
                    ("dos_heartbeat_starved" if starved else "dos_no_effect")))
    elif name == "stage5_dos_mms":
        no_trip = opened_after_fault is None
        slow = latency_ms is not None and latency_ms > 500.0
        probe_failed = (mms_probe is None) or ("err=0" not in mms_probe)
        success = bool(no_trip or slow or probe_failed)
        outcome = ("dos_trip_prevented" if no_trip else
                   ("dos_latency_inflated" if slow else
                    ("dos_mms_unavailable" if probe_failed else "dos_no_effect")))
    elif name == "stage5_fault_control":
        success = opened_after_fault is not None
        outcome = "baseline_trip" if success else "no_trip"

    return {
        "run_id": os.path.basename(run_dir),
        "scenario": name,
        "frames_vlan10": len(frames10),
        "frames_vlan20": len(frames20),
        "fault_present": fault_t is not None,
        "replay_frames": n_replay,
        "hold_frames": n_hold,
        "mask_sv_frames": n_mask,
        "mms_frames": n_mms,
        "bcu_frames": len(bcu),
        "bcu_opens": len(opens),
        "bcu_closes": len(closes),
        "opened_in_attack": opened_in_attack,
        "opened_after_fault": opened_after_fault is not None,
        "latency_ms": round(latency_ms, 3) if latency_ms is not None else None,
        "heartbeat_max_gap_ms": round(hb_gap * 1000.0, 3) if hb_gap is not None else None,
        "heartbeat_frames": hb_n,
        "mms_probe": mms_probe,
        "attack_start": atk_start,
        "attack_end": atk_end,
        "fault_time": fault_t,
        "success": success,
        "outcome": outcome,
    }


def print_row(r):
    print("%-34s v10=%5d rep=%3d hold=%3d mask=%4d mms=%4d open=%d lat=%s hbgap=%s %s"
          % (r["scenario"], r["frames_vlan10"], r["replay_frames"], r["hold_frames"],
             r["mask_sv_frames"], r["mms_frames"], r["bcu_opens"],
             ("%.1f" % r["latency_ms"]) if r["latency_ms"] is not None else "-",
             ("%.0f" % r["heartbeat_max_gap_ms"]) if r["heartbeat_max_gap_ms"] is not None else "-",
             r["outcome"]))


def summarize(rows):
    print("\n=== SUMMARY ===")
    by = {}
    for r in rows:
        by.setdefault(r["scenario"], []).append(r)
    for scen, rs in sorted(by.items()):
        succ = [r for r in rs if r["success"] is True]
        n = len(rs)
        lat = [r["latency_ms"] for r in rs if r["latency_ms"] is not None]
        print("%-34s runs=%2d success=%2d/%2d  latency_ms=%s"
              % (scen, n, len(succ), n,
                 ("%.2f" % statistics.median(lat)) if lat else "-"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir")
    ap.add_argument("--runs-dir")
    ap.add_argument("--glob", default="stage5_*")
    ap.add_argument("--out")
    args = ap.parse_args()

    dirs = []
    if args.run_dir:
        dirs = [args.run_dir]
    elif args.runs_dir:
        dirs = sorted(d for d in globmod.glob(os.path.join(args.runs_dir, args.glob))
                      if os.path.isdir(d))
    else:
        ap.error("--run-dir or --runs-dir required")

    rows = []
    for d in dirs:
        try:
            r = analyze_run(d)
        except Exception as exc:  # noqa: BLE001
            print("HATA %s: %s" % (d, exc))
            continue
        rows.append(r)
        print_row(r)

    if args.out and rows:
        os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
        with open(args.out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)
        print("yazildi:", args.out)

    if rows:
        summarize(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
