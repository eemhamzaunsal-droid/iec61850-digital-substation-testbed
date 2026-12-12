#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/label.py - Per-frame ground-truth labels for a run.

Bir cerceve ancak su iki kosul birlikte saglanirsa ATTACK olur:
  * zamani bir saldiri fazi penceresinin icinde, VE
  * kimligi o fazin saldirgan tanimiyla eslesiyor
    (kaynak MAC/IP ve/veya appid/protokol).

Saldiri penceresi icindeki mesru kaynakli cerceveler REACTION olur
(or. kesicinin kendi GOOSE Pos cevabi). Her saldiri penceresi sinirinda
+/-30 ms'lik kor bandi UNCERTAIN olarak isaretlenir.

Kullanim:
  python3 range/label.py --run-dir runs/<run_id>
"""
from __future__ import print_function

import argparse
import csv
import datetime
import json
import os

DEFAULT_GUARD_MS = 30.0


def load_events(path):
    ev = []
    if not os.path.exists(path):
        return ev
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev.append(json.loads(line))
            except Exception:
                continue
    return ev


def build_windows(events):
    starts = {}
    windows = []
    for e in events:
        kind = e.get("kind")
        if kind == "phase_start":
            starts[e.get("index")] = e
        elif kind == "phase_end":
            s = starts.get(e.get("index"))
            if s is None:
                continue
            windows.append({
                "phase": e.get("phase"),
                "label": e.get("label", "NORMAL"),
                "index": e.get("index"),
                "start_ns": s["t_ns"],
                "end_ns": e["t_ns"],
            })
    windows.sort(key=lambda w: w["start_ns"])
    return windows


def load_scenario(run_dir):
    p = os.path.join(run_dir, "scenario.json")
    if os.path.exists(p):
        try:
            with open(p) as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}


def frame_matches(rec, atk):
    """Does this frame originate from the declared attacker?

    MAC and IP are an identity group: a frame matches if it comes from any
    declared MAC *or* from any declared IP. They are not ANDed, because one
    scenario can be executed over two interfaces that expose different
    identities — the GOOSE/SV vectors spoof the protection MAC on the process
    bus while the MMS vectors arrive on the station bus with a Docker-assigned
    MAC and the attacker IP. appids/protos stay ANDed as payload filters.
    """
    if not atk:
        return False
    macs = [m.lower() for m in (atk.get("src_macs") or [])]
    ips = atk.get("src_ips") or []
    if macs or ips:
        from_mac = macs and str(rec.get("src", "")).lower() in macs
        from_ip = ips and rec.get("src_ip") in ips
        if not (from_mac or from_ip):
            return False
    appids = atk.get("appids")
    # AppID exists only for GOOSE/SV. MMS runs over TCP and has no AppID, so the
    # filter is applied only to frames that actually carry one.
    if appids and rec.get("appid") is not None and rec.get("appid") not in appids:
        return False
    protos = atk.get("protos")
    if protos and rec.get("proto") not in protos:
        return False
    return True


def label_frame(t_ns, rec, attack_windows, guard_ns):
    # 1) sinir kor bandi her seyden once gelir
    for w in attack_windows:
        if (abs(t_ns - w["start_ns"]) <= guard_ns or
                abs(t_ns - w["end_ns"]) <= guard_ns):
            return "UNCERTAIN", w["phase"]
    # 2) saldiri penceresi icinde
    for w in attack_windows:
        if w["start_ns"] <= t_ns <= w["end_ns"]:
            atk = w.get("attack")
            if not atk:
                # kimlik tanimi yok -> pencere etiketini kullan (kaba)
                return w["label"], w["phase"]
            if frame_matches(rec, atk):
                return "ATTACK", w["phase"]
            return "REACTION", w["phase"]
    # 3) pencere disinda ama saldirgan kimligiyle eslesen cerceve
    for w in attack_windows:
        if frame_matches(rec, w.get("attack")):
            return "ATTACKER_ACTIVITY", w["phase"]
    return "NORMAL", None


def main():
    ap = argparse.ArgumentParser(description="per-frame ground truth")
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--guard-ms", type=float, default=DEFAULT_GUARD_MS)
    args = ap.parse_args()

    rd = os.path.abspath(args.run_dir)
    guard_ns = int(args.guard_ms * 1e6)

    events = load_events(os.path.join(rd, "events.jsonl"))
    windows = build_windows(events)
    scenario = load_scenario(rd)
    phase_defs = scenario.get("phases", [])
    for w in windows:
        idx = w.get("index")
        if isinstance(idx, int) and 0 <= idx < len(phase_defs):
            w["attack"] = phase_defs[idx].get("attack")
        else:
            w["attack"] = None
    attack_windows = [w for w in windows
                      if str(w.get("label", "NORMAL")).upper() != "NORMAL"]

    feat_path = os.path.join(rd, "features.jsonl")
    if not os.path.exists(feat_path):
        print("HATA: features.jsonl yok: %s" % feat_path)
        return 2

    frames = []
    with open(feat_path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                frames.append(json.loads(line))
            except Exception:
                continue
    frames.sort(key=lambda r: r.get("t_ns", 0))

    if windows:
        origin = min(w["start_ns"] for w in windows)
    elif frames:
        origin = frames[0]["t_ns"]
    else:
        origin = 0

    out_path = os.path.join(rd, "ground_truth.csv")
    counts = {}
    with open(out_path, "w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["t_ns", "t_rel_ms", "iface", "eth", "proto", "src", "dst",
                     "appid", "st_num", "sq_num", "vlan_vid", "vlan_pcp",
                     "label", "label_phase"])
        for rec in frames:
            t = rec.get("t_ns", 0)
            lab, ph = label_frame(t, rec, attack_windows, guard_ns)
            counts[lab] = counts.get(lab, 0) + 1
            wr.writerow([
                t,
                "%.3f" % ((t - origin) / 1e6),
                rec.get("iface", ""),
                rec.get("eth", ""),
                rec.get("proto", ""),
                rec.get("src", ""),
                rec.get("dst", ""),
                rec.get("appid", ""),
                rec.get("st_num", ""),
                rec.get("sq_num", ""),
                rec.get("vlan_vid", ""),
                rec.get("vlan_pcp", ""),
                lab,
                ph or "",
            ])

    summary = {
        "run_id": os.path.basename(rd),
        "frames": len(frames),
        "counts": counts,
        "windows": [{
            "phase": w["phase"],
            "label": w["label"],
            "duration_ms": round((w["end_ns"] - w["start_ns"]) / 1e6, 3),
        } for w in windows],
        "attack_windows": len(attack_windows),
        "guard_ms": args.guard_ms,
        "generated_iso": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    with open(os.path.join(rd, "label_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1, ensure_ascii=False)
    print(json.dumps(summary, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
