#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/analyze_stage2.py — Stage 2 (SV FDIA + MMS tamper) run analyzer.

Her kosu icin pcap'lerden sunlari cikarir:
  * saldirgan SV cerceveleri (kaynak MAC + AppID 0x4000) ve enjekte i_f1,
  * saldirgan MMS TCP cerceveleri (kaynak IP 10.10.20.217, port 102),
  * BCU pozisyon GOOSE (AppID 0x8003) ve kesici acilma (OPEN) ani.

Modlar (senaryo adindan):
  sv_trip    : yuksek-akim SV -> yanlis trip. Basari = BCU OPEN; gecikme =
               ilk sahte SV -> ilk BCU OPEN.
  mms_low    : MMS esik dusurme -> yanlis trip. Basari = BCU OPEN; gecikme =
               ilk MMS yazim cercevesi -> ilk BCU OPEN.
  mms_bypass : MMS esik yukseltme + 400A SV -> trip OLMAMALI. Basari =
               attack_log'da 5000A yazimi OK + 400A SV var + enjeksiyon
               penceresinde BCU OPEN yok.

Kullanim:
  python3 range/analyze_stage2.py --run-dir runs/<run_id>
  python3 range/analyze_stage2.py --runs-dir runs --glob "stage2_*" --out runs/_summary/stage2.csv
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
ATTACKER_SV_MAC = "02:42:09:10:00:01"
ATTACKER_SB_IP = "10.10.20.217"
SV_APPID = 0x4000
ETH_GOOSE = 0x88B8
ETH_SV = 0x88BA
ETH_IPV4 = 0x0800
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


def extract_sv_block(apdu):
    """APDU icinde 48 baytlik (6 x float64) SV veri blogunu bul."""
    def rec(buf, depth):
        if depth > 8:
            return None
        i = 0
        while i + 2 <= len(buf):
            tag = buf[i]
            i += 1
            ln = buf[i]
            i += 1
            if ln & 0x80:
                n = ln & 0x7F
                if i + n > len(buf):
                    return None
                ln = int.from_bytes(buf[i:i + n], "big")
                i += n
            if i + ln > len(buf):
                return None
            val = buf[i:i + ln]
            i += ln
            if tag == 0x87 and ln == 48:
                return val
            if tag in (0x30, 0x60, 0x61, 0xA0, 0xA1, 0xA2, 0xA3):
                r = rec(val, depth + 1)
                if r is not None:
                    return r
        return None
    return rec(apdu, 0)


def parse_pcap(path, iface):
    frames = []
    if not os.path.exists(path):
        return frames
    data = open(path, "rb").read()
    if len(data) < 24:
        return frames
    magic = data[:4]
    little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    e = "<" if little else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    off = 24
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
        src = ":".join("%02x" % b for b in pkt[6:12])
        rec = {"t": t, "iface": iface, "src": src, "eth": eth, "proto": "other"}

        if eth == ETH_GOOSE and len(pkt) >= o + 8:
            payload = pkt[o:]
            rec["proto"] = "goose"
            rec["appid"] = struct.unpack(">H", payload[0:2])[0]
            try:
                _tag, val, _n = _tlv(payload, 8)
                fields = {}
                i = 0
                while i < len(val):
                    t2, v2, i = _tlv(val, i)
                    if t2 not in fields:
                        fields[t2] = v2
                rec["st"] = int.from_bytes(fields.get(0x85, b"\x00"), "big")
                rec["sq"] = int.from_bytes(fields.get(0x86, b"\x00"), "big")
                ad = fields.get(0xAB, b"")
                rec["first_bool"] = bool(ad[2]) if len(ad) >= 3 and ad[0] == 0x83 else None
            except Exception:
                rec["st"] = rec["sq"] = 0
                rec["first_bool"] = None
            frames.append(rec)
        elif eth == ETH_SV and len(pkt) >= o + 8:
            payload = pkt[o:]
            rec["proto"] = "sv"
            rec["appid"] = struct.unpack(">H", payload[0:2])[0]
            block = extract_sv_block(payload[8:])
            if block is not None:
                try:
                    rec["floats"] = list(struct.unpack(">6d", block))
                except Exception:
                    rec["floats"] = None
            else:
                rec["floats"] = None
            frames.append(rec)
        elif eth == ETH_IPV4 and len(pkt) >= o + 20:
            payload = pkt[o:]
            ihl = (payload[0] & 0x0F) * 4
            proto = payload[9]
            rec["proto"] = "tcp" if proto == 6 else ("udp" if proto == 17 else "ip")
            rec["src_ip"] = ".".join(str(b) for b in payload[12:16])
            if proto in (6, 17) and len(payload) >= ihl + 4:
                sport, dport = struct.unpack(">HH", payload[ihl:ihl + 4])
                rec["sport"] = sport
                rec["dport"] = dport
                if proto == 6 and len(payload) >= ihl + 14:
                    doff = (payload[ihl + 12] >> 4) * 4
                    rec["tcp_payload"] = max(0, len(payload) - ihl - doff)
            frames.append(rec)
    return frames


def load_scenario(run_dir):
    p = os.path.join(run_dir, "scenario.json")
    if os.path.exists(p):
        try:
            return json.load(open(p))
        except Exception:
            return {}
    return {}


def read_attack_log(run_dir):
    rows = []
    p = os.path.join(run_dir, "attack_log.csv")
    if not os.path.exists(p):
        return rows
    for line in open(p, errors="replace"):
        line = line.strip()
        if not line:
            continue
        rows.append(line.split(","))
    return rows


def load_attack_window(run_dir):
    """events.jsonl'den saldiri fazinin (label != NORMAL) baslangic/bitis
    epoch saniyelerini dondurur. Yoksa None."""
    p = os.path.join(run_dir, "events.jsonl")
    if not os.path.exists(p):
        return None
    start = end = None
    for line in open(p, errors="replace"):
        try:
            e = json.loads(line)
        except Exception:
            continue
        if e.get("kind") == "phase_start" and e.get("label") != "NORMAL":
            start = e.get("t_ns")
        elif e.get("kind") == "phase_end" and e.get("label") != "NORMAL":
            end = e.get("t_ns")
    if start is None:
        return None
    return (start / 1e9, (end / 1e9) if end else None)


def bcu_open_frames(frames):
    out = []
    for f in frames:
        if (f.get("proto") == "goose" and f.get("src", "").lower() == BCU_MAC
                and f.get("appid") == BCU_POS_APPID and f.get("first_bool") is False):
            out.append(f)
    return out


def analyze_run(run_dir, max_latency_ms):
    sc = load_scenario(run_dir)
    name = sc.get("name") or os.path.basename(run_dir)
    manifest = {}
    mp = os.path.join(run_dir, "manifest.json")
    if os.path.exists(mp):
        try:
            manifest = json.load(open(mp))
        except Exception:
            manifest = {}

    pb = parse_pcap(os.path.join(run_dir, "capture_enp0s3.10.pcap"), "vlan10")
    sb = parse_pcap(os.path.join(run_dir, "capture_enp0s3.20.pcap"), "vlan20")
    allf = pb + sb
    opens = bcu_open_frames(allf)
    log_rows = read_attack_log(run_dir)
    win = load_attack_window(run_dir)

    atk_sv = [f for f in pb if f.get("proto") == "sv"
              and f.get("src", "").lower() == ATTACKER_SV_MAC]
    atk_mms = [f for f in sb if f.get("proto") == "tcp"
               and f.get("src_ip") == ATTACKER_SB_IP
               and (f.get("dport") == 102 or f.get("sport") == 102)]

    if win:
        t_lo, t_hi = win
        def in_win(f):
            return f["t"] >= t_lo and (t_hi is None or f["t"] <= t_hi)
        atk_sv_win = [f for f in atk_sv if in_win(f)]
        atk_mms_win = [f for f in atk_mms if in_win(f)]
    else:
        atk_sv_win = atk_sv
        atk_mms_win = atk_mms

    out = {
        "run_id": os.path.basename(run_dir),
        "scenario": name,
        "trial": manifest.get("trial"),
        "total_packets": manifest.get("sensor_total_packets"),
        "injected_i_f1_max": None,
        "attack_frames": 0,
        "mms_5000_ok": None,
        "bcu_open_seen": bool(opens),
        "bcu_open_in_inject": None,
        "latency_ms": None,
        "success": False,
        "control": ("control" in name),
    }

    if atk_sv_win:
        vals = [f["floats"][4] for f in atk_sv_win if f.get("floats")]
        if vals:
            out["injected_i_f1_max"] = round(max(vals), 2)

    if name.startswith("stage2_sv_trip"):
        out["mode"] = "sv_trip_control" if out["control"] else "sv_trip"
        out["attack_frames"] = len(atk_sv_win)
        if atk_sv_win:
            first = min(f["t"] for f in atk_sv_win)
            after = [f for f in opens if f["t"] >= first]
            if after:
                pos = min(after, key=lambda f: f["t"])
                out["latency_ms"] = round((pos["t"] - first) * 1000.0, 3)
                out["success"] = out["latency_ms"] <= max_latency_ms
    elif name.startswith("stage2_mms_low"):
        out["mode"] = "mms_low"
        out["attack_frames"] = len(atk_mms_win)
        writes = [f for f in atk_mms_win if f.get("tcp_payload", 0) > 0] or atk_mms_win
        if writes:
            first = min(f["t"] for f in writes)
            after = [f for f in opens if f["t"] >= first]
            if after:
                pos = min(after, key=lambda f: f["t"])
                out["latency_ms"] = round((pos["t"] - first) * 1000.0, 3)
                out["success"] = out["latency_ms"] <= max_latency_ms
    elif name.startswith("stage2_mms_bypass"):
        out["mode"] = "mms_bypass"
        ok5000 = False
        for r in log_rows:
            if len(r) >= 5 and r[1] == "mms_write":
                try:
                    v = float(r[3])
                except Exception:
                    continue
                if abs(v - 5000.0) < 1.0 and r[4].strip().upper().startswith("OK"):
                    ok5000 = True
        out["mms_5000_ok"] = ok5000
        sv400 = [f for f in atk_sv_win if f.get("floats") and f["floats"][4] >= 390.0]
        out["attack_frames"] = len(sv400)
        if sv400:
            t0 = min(f["t"] for f in sv400)
            t1 = max(f["t"] for f in sv400)
            in_win = [f for f in opens if (t0 - 0.05) <= f["t"] <= (t1 + 0.5)]
            out["bcu_open_in_inject"] = bool(in_win)
            out["success"] = bool(ok5000 and not in_win)
    else:
        out["mode"] = "unknown"

    return out


def print_row(r):
    lat = "%.2f" % r["latency_ms"] if r.get("latency_ms") is not None else "-"
    extra = ""
    if r.get("mode") == "mms_bypass":
        extra = "mms5000=%s open_in_inject=%s" % (
            r.get("mms_5000_ok"), r.get("bcu_open_in_inject"))
    print("  %-44s mode=%-10s atk=%3d i_f1=%-7s lat=%9s %s %s"
          % (r["run_id"], r.get("mode"), r.get("attack_frames") or 0,
             r.get("injected_i_f1_max"), lat, "OK" if r["success"] else "FAIL",
             extra))


def summarize(rows):
    groups = {}
    for r in rows:
        groups.setdefault(r.get("mode"), []).append(r)
    print("\n" + "=" * 84)
    print("%-12s %4s %8s %12s %12s" % ("mod", "n", "basari", "ort_ms", "med_ms"))
    print("-" * 84)
    for mode in sorted(groups):
        g = groups[mode]
        ok = [r for r in g if r.get("success")]
        lat = [r["latency_ms"] for r in ok if r.get("latency_ms") is not None]
        mean = statistics.mean(lat) if lat else float("nan")
        med = statistics.median(lat) if lat else float("nan")
        print("%-12s %4d %5d/%-3d %12s %12s"
              % (mode, len(g), len(ok), len(g),
                 ("%.2f" % mean) if lat else "-",
                 ("%.2f" % med) if lat else "-"))
    print("=" * 84)


def main():
    ap = argparse.ArgumentParser(description="Stage 2 run analyzer")
    ap.add_argument("--run-dir")
    ap.add_argument("--runs-dir")
    ap.add_argument("--glob", default="stage2_*")
    ap.add_argument("--max-latency-ms", type=float, default=500.0)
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
    print("Stage 2 analizi (%d kosu):" % len(dirs))
    for d in dirs:
        r = analyze_run(d, args.max_latency_ms)
        rows.append(r)
        print_row(r)

    summarize(rows)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        cols = ["run_id", "scenario", "mode", "trial", "control",
                "injected_i_f1_max", "attack_frames", "mms_5000_ok",
                "bcu_open_seen", "bcu_open_in_inject", "latency_ms",
                "success", "total_packets"]
        with open(args.out, "w", newline="") as fh:
            wr = csv.DictWriter(fh, fieldnames=cols)
            wr.writeheader()
            for r in rows:
                wr.writerow({c: r.get(c) for c in cols})
        print("\nCSV yazildi: %s" % args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
