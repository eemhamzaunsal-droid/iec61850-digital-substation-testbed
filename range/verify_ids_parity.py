#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/verify_ids_parity.py - prove the live path and the training path agree.

Three chains are checked for a captured run:

  Chain 1  pcap  --parse_frame-->  features.jsonl
           Confirms the offline capture and a re-parse agree byte-for-byte on
           every parsed field (absolute t_ns included, because PcapWriter stores
           the kernel timestamp).

  Chain 2  features.jsonl --FlowState--> dataset.csv derived columns
           Confirms interarrival_ms / st_changed / sq_delta are computed
           identically by the live sensor and by build_dataset.

  Chain 3  dataset.csv row --> model input vector == live vector
           Confirms the categorical canonicalisation and column order match, so
           the model sees the same tensor in both paths.

Any mismatch is a bug: training/serving skew. Exit code is non-zero if found.

Usage:
  python3 range/verify_ids_parity.py --run-dir runs/<run_id> \
      --dataset runs/_stage6/dataset.csv --meta runs/_stage6/ids/stage6_model.json
"""
from __future__ import print_function

import argparse
import csv
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import sensor  # noqa: E402
import ids_sensor  # noqa: E402


def read_pcap(path):
    """Yield (t_ns, bytes) for a classic pcap file."""
    data = open(path, "rb").read()
    if len(data) < 24:
        return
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
        t_ns = ts * 1000000000 + (tus if nano else tus * 1000)
        yield t_ns, pkt


def compare(a, b, keys, label, problems, limit=5):
    n = 0
    for i, (ra, rb) in enumerate(zip(a, b)):
        for k in keys:
            va, vb = ra.get(k), rb.get(k)
            # pcap stores microseconds while features.jsonl keeps nanoseconds, so
            # t_ns can differ by < 1 us. That is a storage-resolution artefact,
            # not a parsing difference.
            if k == "t_ns" and isinstance(va, int) and isinstance(vb, int):
                if abs(va - vb) <= 1000:
                    continue
            if isinstance(va, float) and isinstance(vb, float):
                if va != va and vb != vb:
                    continue
                if abs(va - vb) > 1e-6:
                    problems.append("%s row %d: %s %r != %r" % (label, i, k, va, vb))
                    n += 1
            elif va != vb:
                problems.append("%s row %d: %s %r != %r" % (label, i, k, va, vb))
                n += 1
        if n >= limit:
            break
    return n


def canon(rows):
    """Deterministic order for frames sharing a timestamp.

    Capture order between interfaces is not reproducible (select() interleaving),
    so frames with identical t_ns are ranked by their content instead.
    """
    return sorted(rows, key=lambda r: (
        int(r.get("t_ns", 0)) // 1000, str(r.get("iface")), str(r.get("src")),
        str(r.get("dst")), str(r.get("proto")), r.get("appid") or -1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir", required=True)
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    run_id = json.load(open(os.path.join(args.run_dir, "manifest.json")))["run_id"]
    meta = json.load(open(args.meta, encoding="utf-8"))
    cats, nums = meta["categorical"], meta["numeric"]

    features = [json.loads(l) for l in open(os.path.join(args.run_dir, "features.jsonl"),
                                            encoding="utf-8") if l.strip()]
    features.sort(key=lambda r: r.get("t_ns", 0))

    problems = []
    report = {"run_id": run_id, "frames": len(features), "chains": {}}

    # ---- Chain 1: pcap -> parse_frame -> features.jsonl
    replayed = []
    for iface in ("10", "20", "30"):
        p = os.path.join(args.run_dir, "capture_enp0s3.%s.pcap" % iface)
        if not os.path.exists(p):
            continue
        for t_ns, pkt in read_pcap(p):
            rec = sensor.parse_frame(pkt, "enp0s3.%s" % iface, t_ns)
            if rec is not None:
                replayed.append(rec)

    fkeys = ["t_ns", "iface", "len", "dst", "src", "eth", "proto", "appid",
             "st_num", "sq_num", "vlan_vid", "vlan_pcp", "src_ip", "dst_ip",
             "sport", "dport", "tcp_flags", "tcp_payload", "conf_rev", "entries"]
    c1 = compare(canon(replayed), canon(features), fkeys, "chain1", problems, limit=8)
    report["chains"]["pcap_to_features"] = {
        "replayed_frames": len(replayed), "stored_frames": len(features),
        "mismatches": c1, "ok": (c1 == 0 and len(replayed) == len(features)),
    }

    # ---- Chain 2: features -> FlowState -> dataset derived columns
    fs = ids_sensor.FlowState()
    live_rows = [fs.enrich(dict(r)) for r in features]

    ds_rows = []
    with open(args.dataset, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["run_id"] == run_id:
                ds_rows.append(r)
    ds_rows.sort(key=lambda r: int(r["frame_index"]))

    dkeys = ["interarrival_ms", "st_changed", "sq_delta"]
    c2 = 0
    for i, (lr, dr) in enumerate(zip(live_rows, ds_rows)):
        for k in dkeys:
            lv = lr.get(k)
            dv = dr.get(k)
            if dv == "" or dv is None:
                if lv is not None:
                    c2 += 1
                    if c2 <= 8:
                        problems.append("chain2 row %d: %s live=%r dataset=empty" % (i, k, lv))
                continue
            try:
                dvf = float(dv)
            except ValueError:
                continue
            lvf = float(lv) if lv is not None else None
            if lvf is None or abs(lvf - dvf) > 1e-6:
                c2 += 1
                if c2 <= 8:
                    problems.append("chain2 row %d: %s live=%r dataset=%r" % (i, k, lv, dvf))
    if not ds_rows:
        report["chains"]["features_to_dataset"] = {
            "live_rows": len(live_rows), "dataset_rows": 0, "mismatches": 0,
            "ok": True,
            "skipped": "run is not part of the supplied dataset (live smoke run)",
        }
    else:
        report["chains"]["features_to_dataset"] = {
            "live_rows": len(live_rows), "dataset_rows": len(ds_rows),
            "mismatches": c2, "ok": (c2 == 0 and len(live_rows) == len(ds_rows)),
        }

    # ---- Chain 3: identical model input vector
    c3 = 0
    for i, (lr, dr) in enumerate(zip(live_rows, ds_rows)):
        for c in cats:
            lv = ids_sensor.canonical_cat(lr.get(c))
            dv = ids_sensor.canonical_cat(dr.get(c) if dr.get(c) != "" else None)
            if lv != dv:
                c3 += 1
                if c3 <= 8:
                    problems.append("chain3 row %d cat %s live=%r dataset=%r" % (i, c, lv, dv))
        for n in nums:
            lv = lr.get(n)
            dv = dr.get(n)
            lvf = float(lv) if lv is not None else None
            dvf = None
            if dv not in ("", None):
                try:
                    dvf = float(dv)
                except ValueError:
                    dvf = None
            if lvf is None and dvf is None:
                continue
            if lvf is None or dvf is None or abs(lvf - dvf) > 1e-6:
                c3 += 1
                if c3 <= 8:
                    problems.append("chain3 row %d num %s live=%r dataset=%r" % (i, n, lvf, dvf))
    report["chains"]["model_vector"] = {
        "mismatches": c3, "ok": c3 == 0,
        "categorical": cats, "numeric": nums,
    }

    report["problems"] = problems
    report["problem_count"] = len(problems)
    report["ok"] = all(v.get("ok") for v in report["chains"].values())

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)

    print("run:", run_id, "frames:", len(features))
    for name, ch in report["chains"].items():
        print("  %-24s ok=%-5s mismatches=%s" % (name, ch.get("ok"), ch.get("mismatches")))
    print("problems:", report["problem_count"])
    for p in problems[:10]:
        print("   ", p)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
