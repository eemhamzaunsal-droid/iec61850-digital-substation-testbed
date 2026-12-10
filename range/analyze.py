#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/analyze.py - GOOSE saldiri kosularini pcap'ten analiz eder.

Her kosu icin:
  * saldirgan GOOSE cercevelerini (kaynak MAC + hedef AppID) bulur,
  * BCU pozisyon GOOSE cercevesini (AppID 0x8003) bulur,
  * ilk saldiri cercevesi -> ilk BCU cevabi gecikmesini (ms) olcer,
  * BCU cevabindaki ilk boolean'i (kesici durumu) cozer,
  * basariyi (kesici acildi + gecikme esigi) belirler.

Kullanim:
  python3 range/analyze.py --run-dir runs/<run_id>
  python3 range/analyze.py --runs-dir runs --glob "stage1_*" --out runs/_summary/stage1.csv
"""
from __future__ import print_function

import argparse
import csv
import glob as globmod
import json
import os
import statistics
import struct
import sys

BCU_MAC = "02:42:03:10:00:01"
BCU_POS_APPID = 0x8003
ATTACKER_MAC = "02:42:09:10:00:01"
ETH_GOOSE = 0x88B8
ETH_VLAN = (0x8100, 0x88A8)


def _tlv(buf, i):
    tag = buf[i]
    i += 1
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def decode_all_data(raw):
    """allData TLV'lerini (tag, tip, deger) listesine cevirir."""
    out = []
    i = 0
    while i < len(raw):
        tag = raw[i]
        i += 1
        if i >= len(raw):
            break
        length = raw[i]
        i += 1
        if length & 0x80:
            n = length & 0x7F
            length = int.from_bytes(raw[i:i + n], "big")
            i += n
        val = raw[i:i + length]
        i += length
        if tag == 0x83:
            out.append(("bool", bool(val[0]) if val else None))
        elif tag == 0x85:
            out.append(("int", int.from_bytes(val, "big", signed=True)))
        elif tag == 0x87:
            out.append(("uint", int.from_bytes(val, "big")))
        elif tag == 0x91 and len(val) == 4:
            out.append(("float", struct.unpack(">f", val)[0]))
        elif tag == 0x8A:
            out.append(("raw", val.hex()))
        else:
            out.append(("raw", val.hex()))
    return out


def parse_goose_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        return []
    magic = data[:4]
    little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    e = "<" if little else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    off = 24
    frames = []
    while off + 16 <= len(data):
        ts, tus, inc, _orig = struct.unpack(e + "IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + inc]
        off += inc
        t = ts + tus / (1e9 if nano else 1e6)
        if len(pkt) < 14:
            continue
        eth = struct.unpack(">H", pkt[12:14])[0]
        o = 14
        if eth in ETH_VLAN:
            if len(pkt) < 18:
                continue
            eth = struct.unpack(">H", pkt[16:18])[0]
            o = 18
        if eth != ETH_GOOSE or len(pkt) < o + 8:
            continue
        payload = pkt[o:]
        appid = struct.unpack(">H", payload[0:2])[0]
        src = ":".join("%02x" % b for b in pkt[6:12])
        dst = ":".join("%02x" % b for b in pkt[0:6])
        try:
            _tag, val, _nxt = _tlv(payload, 8)
            fields = {}
            i = 0
            while i < len(val):
                t2, v2, i = _tlv(val, i)
                if t2 not in fields:
                    fields[t2] = v2
            st = int.from_bytes(fields.get(0x85, b"\x00"), "big")
            sq = int.from_bytes(fields.get(0x86, b"\x00"), "big")
            cref = fields.get(0x80, b"").decode("latin1", "replace")
            all_data = fields.get(0xAB, b"")
            decoded = decode_all_data(all_data)
        except Exception:
            st = sq = 0
            cref = ""
            decoded = []
        frames.append({
            "t": t, "src": src, "dst": dst, "appid": appid,
            "st": st, "sq": sq, "gocb": cref, "values": decoded,
        })
    return frames


def load_scenario(run_dir):
    p = os.path.join(run_dir, "scenario.json")
    if os.path.exists(p):
        try:
            with open(p) as fh:
                return json.load(fh)
        except Exception:
            return {}
    return {}


def attacker_identity(scenario):
    macs = set()
    appids = set()
    for ph in scenario.get("phases", []):
        atk = ph.get("attack") or {}
        for m in atk.get("src_macs", []) or []:
            macs.add(m.lower())
        for a in atk.get("appids", []) or []:
            appids.add(a)
    if not macs:
        macs.add(ATTACKER_MAC)
    return macs, appids


def analyze_run(run_dir, max_latency_ms):
    scenario = load_scenario(run_dir)
    name = scenario.get("name") or os.path.basename(run_dir)
    manifest = {}
    mp = os.path.join(run_dir, "manifest.json")
    if os.path.exists(mp):
        try:
            with open(mp) as fh:
                manifest = json.load(fh)
        except Exception:
            manifest = {}

    attacker_macs, attack_appids = attacker_identity(scenario)
    pcap = os.path.join(run_dir, "capture_enp0s3.10.pcap")
    if not os.path.exists(pcap):
        return {"run_id": os.path.basename(run_dir), "scenario": name,
                "error": "pcap yok"}

    frames = parse_goose_pcap(pcap)
    atk = [f for f in frames
           if f["src"].lower() in attacker_macs
           and (not attack_appids or f["appid"] in attack_appids)]
    pos = [f for f in frames
           if f["src"].lower() == BCU_MAC.lower()
           and f["appid"] == BCU_POS_APPID]

    first_attack = min((f["t"] for f in atk), default=None)
    latency_ms = None
    bcu_open = None
    pos_after = None
    if first_attack is not None:
        after = [f for f in pos if f["t"] >= first_attack
                 and f["values"] and f["values"][0] == ("bool", False)]
        if after:
            pos_after = min(after, key=lambda f: f["t"])
            latency_ms = (pos_after["t"] - first_attack) * 1000.0
            if pos_after["values"] and pos_after["values"][0][0] == "bool":
                bcu_open = (pos_after["values"][0][1] is False)

    success = bool(bcu_open is True and latency_ms is not None
                   and latency_ms <= max_latency_ms)

    return {
        "run_id": os.path.basename(run_dir),
        "scenario": name,
        "trial": manifest.get("trial"),
        "attack_frames": len(atk),
        "bcu_pos_frames": len(pos),
        "latency_ms": round(latency_ms, 3) if latency_ms is not None else None,
        "bcu_open": bcu_open,
        "success": success,
        "attack_log_lines": manifest.get("attack_log_new_lines"),
        "total_packets": manifest.get("sensor_total_packets"),
    }


def print_row(r):
    if r.get("error"):
        print("  %-46s HATA: %s" % (r["run_id"], r["error"]))
        return
    lat = "%.2f" % r["latency_ms"] if r["latency_ms"] is not None else "-"
    print("  %-46s atk=%d pos=%d lat=%8s ms open=%-5s %s"
          % (r["run_id"], r["attack_frames"], r["bcu_pos_frames"], lat,
             str(r["bcu_open"]), "OK" if r["success"] else "FAIL"))


def summarize(rows):
    groups = {}
    for r in rows:
        if r.get("error"):
            continue
        groups.setdefault(r["scenario"], []).append(r)
    print("\n" + "=" * 78)
    print("%-22s %4s %8s %10s %10s %10s" %
          ("senaryo", "n", "basari", "ort_ms", "med_ms", "max_ms"))
    print("-" * 78)
    for name in sorted(groups):
        g = groups[name]
        ok = [r for r in g if r["success"]]
        lat = [r["latency_ms"] for r in ok if r["latency_ms"] is not None]
        mean = statistics.mean(lat) if lat else float("nan")
        med = statistics.median(lat) if lat else float("nan")
        mx = max(lat) if lat else float("nan")
        print("%-22s %4d %5d/%-3d %10.2f %10.2f %10.2f"
              % (name, len(g), len(ok), len(g), mean, med, mx))
    print("=" * 78)


def main():
    ap = argparse.ArgumentParser(description="GOOSE attack run analyzer")
    ap.add_argument("--run-dir")
    ap.add_argument("--runs-dir")
    ap.add_argument("--glob", default="stage1_*")
    ap.add_argument("--max-latency-ms", type=float, default=200.0)
    ap.add_argument("--out")
    args = ap.parse_args()

    dirs = []
    if args.run_dir:
        dirs.append(os.path.abspath(args.run_dir))
    elif args.runs_dir:
        pattern = os.path.join(os.path.abspath(args.runs_dir), args.glob)
        dirs = sorted(d for d in globmod.glob(pattern) if os.path.isdir(d))
    else:
        print("HATA: --run-dir veya --runs-dir gerekli")
        return 2

    if not dirs:
        print("HATA: kosu klasoru bulunamadi")
        return 2

    rows = []
    print("Kosu analizi (%d klasor):" % len(dirs))
    for d in dirs:
        r = analyze_run(d, args.max_latency_ms)
        rows.append(r)
        print_row(r)

    summarize(rows)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        cols = ["run_id", "scenario", "trial", "attack_frames",
                "bcu_pos_frames", "latency_ms", "bcu_open", "success",
                "attack_log_lines", "total_packets"]
        with open(args.out, "w", newline="") as fh:
            wr = csv.DictWriter(fh, fieldnames=cols)
            wr.writeheader()
            for r in rows:
                wr.writerow({c: r.get(c) for c in cols})
        print("\nCSV yazildi: %s" % args.out)

    return 0


if __name__ == "__main__":
    sys.exit(main())
