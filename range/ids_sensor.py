#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/ids_sensor.py - live intrusion detection sensor.

Runs inside the ids_sensor container on the host network namespace, passively
capturing VLAN10/20/30 and scoring every frame with the Stage 6 model.

Design notes
------------
* Features are built with the *same* parser (sensor.parse_frame) and the *same*
  derived-feature logic as range/build_dataset.py, so training and inference
  cannot drift. Any change here must be mirrored there.
* Two detection rules run in parallel and are reported separately:
    - ml_model          : P(malicious) >= threshold
    - stnum_regression  : a Trip frame whose stNum goes backwards (replay).
      This rule exists because replayed frames carry the legitimate MAC and are
      invisible to packet-level features.
* Alerts are debounced per (src, appid, rule) with a cooldown so one attack does
  not produce thousands of console lines.
* detect_latency_ms is measured on kernel RX timestamps from the first frame
  of the current burst (gap > 1 s on that flow) to the triggering frame.
  processing_ms is the sensor's own cost: kernel frame time -> alert emitted.
  Neither is the time since the campaign attack phase began; joining the
  campaign timeline (events.jsonl) is what produces that figure.
* The vector label is *inferred* from protocol/port heuristics. It is a UI hint,
  not ground truth.

Usage (inside container):
  python3 ids_sensor.py --ifaces enp0s3.10,enp0s3.20,enp0s3.30 \
      --model /app/models/stage6_model.joblib --meta /app/models/stage6_model.json \
      --alert-host 172.17.0.1 --alert-port 5010
"""
from __future__ import print_function

import argparse
import collections
import json
import os
import select
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import sensor  # noqa: E402

ETH_P_ALL = 0x0003
PROT_TRIP_APPID = 0x8001
BCU_POS_APPID = 0x8003
SV_APPID = 0x4000
MMS_PORT = 102
BURST_GAP_S = 1.0
# A Trip publisher silent for longer than this may legitimately restart its
# stNum sequence; the regression baseline is dropped after such a gap.
STNUM_SILENCE_S = 10.0

running = True


def _stop(signum, frame):
    global running
    running = False


def canonical_cat(v):
    """Must match range/train_ids.py canonical_cat exactly."""
    if v is None:
        return "__NA__"
    try:
        if isinstance(v, float) and v != v:
            return "__NA__"
        if isinstance(v, float) and float(v).is_integer():
            return str(int(v))
        if isinstance(v, (int,)) and not isinstance(v, bool):
            return str(v)
    except (TypeError, ValueError):
        pass
    s = str(v)
    return "__NA__" if s == "" or s == "nan" else s


class FlowState(object):
    """Per-flow previous frame, mirroring build_dataset's derived features."""

    def __init__(self):
        self.prev = {}

    @staticmethod
    def key(rec):
        return (rec.get("iface"), rec.get("src"), rec.get("dst"),
                rec.get("proto"), rec.get("appid"),
                rec.get("src_ip"), rec.get("dst_ip"),
                rec.get("sport"), rec.get("dport"))

    def enrich(self, rec):
        increment = rec.copy()
        k = self.key(rec)
        prev = self.prev.get(k)
        if prev:
            increment["interarrival_ms"] = (rec["t_ns"] - prev["t_ns"]) / 1e6
            if "st_num" in rec and "st_num" in prev:
                increment["st_changed"] = int(rec["st_num"] != prev["st_num"])
            if "sq_num" in rec and "sq_num" in prev:
                increment["sq_delta"] = rec["sq_num"] - prev["sq_num"]
        self.prev[k] = rec
        return increment


def tcp_payload(pkt):
    """Return the TCP payload (bytes) or None. Mirrors sensor.parse_frame offsets."""
    if len(pkt) < 14:
        return None
    eth = struct.unpack(">H", pkt[12:14])[0]
    o = 14
    if eth in (0x8100, 0x88A8):
        if len(pkt) < 18:
            return None
        eth = struct.unpack(">H", pkt[16:18])[0]
        o = 18
    if eth != 0x0800:
        return None
    ip = pkt[o:]
    if len(ip) < 20 or ip[9] != 6:
        return None
    ihl = (ip[0] & 0x0F) * 4
    tcp = ip[ihl:]
    if len(tcp) < 20:
        return None
    doff = (tcp[12] >> 4) * 4
    return tcp[doff:]


def mms_write_ref(payload):
    """Return the written object reference if this is an MMS write, else None.

    A $SP$/$ST$ object reference followed by an MMS value TLV is a write
    request. Reads carry the reference and stop; they have no value TLV.
    Validated on 680 attacker packets (170/170 writes) and 4487 benign
    packets (0 false positives).
    """
    if not payload:
        return None
    idx = max(payload.rfind(b"$SP$"), payload.rfind(b"$ST$"))
    if idx < 0:
        return None
    rest = payload[idx:]
    is_write = False
    for i in range(len(rest) - 3):
        if rest[i] != 0xA0:
            continue
        ln = rest[i + 1]
        tag = rest[i + 2]
        if 0x80 <= tag <= 0x8F and rest[i + 3] == ln - 2:
            is_write = True
            break
    if not is_write:
        return None
    # The reference is split across ASN.1 UTF8String components, so take a
    # window around the marker and keep only printable characters.
    lo = max(0, idx - 40)
    hi = min(len(payload), idx + 60)
    ref = "".join(chr(c) for c in payload[lo:hi] if 0x20 <= c <= 0x7E)
    return ref[-120:] if ref else "?"


def is_mms_write(payload):
    return mms_write_ref(payload) is not None


def infer_vector(rec, stale_trip, mms_write=False, mms_flood=False):
    """UI hint only; not ground truth."""
    if stale_trip:
        return "2"
    if mms_flood:
        return "6"
    if mms_write:
        return "5"
    proto = rec.get("proto")
    if proto == "tcp" and rec.get("dport") == MMS_PORT:
        return "5"
    if proto == "sv" and rec.get("appid") == SV_APPID:
        return "3"
    if proto == "goose":
        if rec.get("appid") == PROT_TRIP_APPID:
            return "1"
        return "2"
    return "?"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ifaces", default="enp0s3.10,enp0s3.20,enp0s3.30")
    ap.add_argument("--model", required=True)
    ap.add_argument("--meta", required=True)
    ap.add_argument("--threshold", type=float, default=None,
                    help="override the tuned threshold stored in the metadata")
    ap.add_argument("--alert-host", default="172.17.0.1")
    ap.add_argument("--alert-port", type=int, default=5010)
    ap.add_argument("--heartbeat-s", type=float, default=1.0)
    ap.add_argument("--cooldown-ms", type=float, default=1000.0)
    ap.add_argument("--stats-s", type=float, default=10.0)
    ap.add_argument("--debug-dump", default=None,
                    help="write scored feature rows above --debug-min to this JSONL")
    ap.add_argument("--debug-min", type=float, default=0.5)
    ap.add_argument("--mms-syn-rate", type=int, default=20,
                    help="SYN/s to port 102 from one source that counts as a flood")
    ap.add_argument("--persistence", type=int, default=2,
                    help="consecutive above-threshold frames required for an ML alert")
    ap.add_argument("--warmup-frames", type=int, default=3,
                    help="frames to observe on a flow before ML alerts apply")
    args = ap.parse_args()

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    import joblib
    import numpy as np
    import pandas as pd

    model = joblib.load(args.model)
    with open(args.meta, encoding="utf-8") as fh:
        meta = json.load(fh)
    cats = meta["categorical"]
    nums = meta["numeric"]
    threshold = float(args.threshold if args.threshold is not None
                      else meta.get("fpr_threshold",
                                    meta.get("tuned_threshold", 0.5)))

    alert_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dest = (args.alert_host, args.alert_port)

    ifaces = [x.strip() for x in args.ifaces.split(",") if x.strip()]
    socks = {}
    for iface in ifaces:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.bind((iface, 0))
            s.setblocking(False)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            except Exception:  # noqa: BLE001
                pass
            # Enable kernel RX timestamps so interarrival_ms matches training.
            try:
                s.setsockopt(socket.SOL_SOCKET, sensor.SO_TIMESTAMPNS, 1)
            except Exception:  # noqa: BLE001
                pass
            socks[s] = iface
        except Exception as exc:  # noqa: BLE001
            print("WARN: %s acilamadi: %s" % (iface, exc), flush=True)
    if not socks:
        print("ERROR: hicbir arayuz acilamadi", flush=True)
        return 2

    flows = FlowState()
    flow_seen = {}
    ml_streak = {}
    stnum_pairs = {}
    syn_log = {}
    max_st = {}
    burst_first_ns = {}
    last_alert = {}
    processed = 0
    alerts = 0
    started = time.time()
    next_heartbeat = time.time()
    next_stats = time.time() + args.stats_s
    window_count = 0
    window_start = time.time()

    print("IDS sensor ready: ifaces=%s model=%s threshold=%.2f"
          % (",".join(socks.values()), meta.get("model"), threshold), flush=True)

    while running:
        timeout = max(0.0, next_heartbeat - time.time())
        try:
            ready, _, _ = select.select(list(socks.keys()), [], [], timeout)
        except InterruptedError:
            continue

        # Drain every ready socket into a batch. Per-row sklearn inference
        # costs ~25 ms (40 pps); batching 64 rows costs ~24 ms (2600 rows/s),
        # so the sensor keeps up with a 4 kpps flood instead of dropping.
        batch = []
        for s in ready:
            iface = socks[s]
            while True:
                try:
                    pkt, ancdata, _flags, _addr = s.recvmsg(65535, socket.CMSG_SPACE(16))
                except BlockingIOError:
                    break
                except Exception:  # noqa: BLE001
                    break
                t_ns = sensor._anc_timestamp_ns(ancdata)
                if t_ns is None:
                    t_ns = time.time_ns()
                rec = sensor.parse_frame(pkt, iface, t_ns)
                if rec is None:
                    continue
                processed += 1
                window_count += 1
                inc = flows.enrich(rec)

                row = {}
                for c in cats:
                    row[c] = canonical_cat(inc.get(c))
                for n in nums:
                    v = inc.get(n)
                    row[n] = np.nan if v is None else float(v)

                # stNum regression must be tracked per publisher, not globally:
                # a spoofed frame with a huge stNum would otherwise poison the
                # baseline and make the legitimate publisher look like a replay.
                # The baseline also expires after STNUM_SILENCE_S: a publisher
                # that restarts legitimately begins again at a low stNum, and a
                # stale baseline would report that as a replay.
                stale = False
                if rec.get("appid") == PROT_TRIP_APPID and rec.get("st_num") is not None:
                    st = rec["st_num"]
                    st_key = (rec.get("src"), rec.get("appid"))
                    prev = max_st.get(st_key)
                    if prev is not None:
                        prev_max, prev_t = prev
                        if (t_ns - prev_t) / 1e9 > STNUM_SILENCE_S:
                            prev_max = None
                    else:
                        prev_max, prev_t = None, t_ns
                    if prev_max is not None and st < prev_max:
                        stale = True
                    if prev_max is None or st > prev_max:
                        max_st[st_key] = (st, t_ns)
                    else:
                        max_st[st_key] = (prev_max, t_ns)

                # Exact duplicate detection: a GOOSE retransmission keeps stNum
                # and increases sqNum, so seeing the same (stNum, sqNum) pair
                # twice from one publisher is a replayed frame. This catches a
                # replay of the most recent frame, which the monotonic check
                # misses because the stNum is equal rather than smaller.
                dup = False
                if rec.get("appid") == PROT_TRIP_APPID and rec.get("st_num") is not None:
                    pair = (rec.get("src"), rec.get("appid"),
                            rec["st_num"], rec.get("sq_num"))
                    seen_pairs = stnum_pairs.setdefault(
                        (rec.get("src"), rec.get("appid")), set())
                    if pair in seen_pairs:
                        dup = True
                    else:
                        seen_pairs.add(pair)
                        if len(seen_pairs) > 4096:
                            seen_pairs.clear()
                            seen_pairs.add(pair)

                is_mms = (rec.get("proto") == "tcp"
                          and (rec.get("dport") == MMS_PORT or rec.get("sport") == MMS_PORT))
                has_payload = (rec.get("tcp_payload") or 0) > 0
                mms_write = False
                mms_ref = None
                if is_mms and has_payload:
                    mms_ref = mms_write_ref(tcp_payload(pkt))
                    mms_write = mms_ref is not None

                mms_flood = False
                if rec.get("proto") == "tcp" and rec.get("dport") == MMS_PORT \
                        and rec.get("tcp_flags") == 0x02:
                    now_syn = time.time()
                    dq = syn_log.setdefault(rec.get("src"), collections.deque())
                    dq.append(now_syn)
                    while dq and now_syn - dq[0] > 1.0:
                        dq.popleft()
                    if len(dq) > args.mms_syn_rate:
                        mms_flood = True

                fkey = flows.key(rec)
                seen = flow_seen.get(fkey, 0) + 1
                flow_seen[fkey] = seen
                ml_applicable = not (is_mms and not has_payload)
                batch.append({
                    "rec": rec, "row": row, "t_ns": t_ns, "stale": stale,
                    "mms_write": mms_write, "mms_flood": mms_flood, "mms_ref": mms_ref, "dup": dup,
                    "syn_count": len(dq) if mms_flood else 0,
                    "seen": seen, "ml_applicable": ml_applicable,
                })

        if batch:
            X = pd.DataFrame([b["row"] for b in batch], columns=cats + nums)
            # The transport taskset is small; a single predict_proba call per
            # batch is what keeps the pipeline real-time.
            probs = model.predict_proba(X)[:, 1]
            for b, prob in zip(batch, probs):
                rec = b["rec"]
                if args.debug_dump and prob >= args.debug_min:
                    try:
                        with open(args.debug_dump, "a", encoding="utf-8") as fh:
                            fh.write(json.dumps({
                                "prob": float(prob),
                                "cats": {c: b["row"][c] for c in cats},
                                "nums": {n: (None if pd.isna(b["row"][n])
                                             else float(b["row"][n])) for n in nums},
                            }) + "\n")
                    except Exception:  # noqa: BLE001
                        pass

                rules = []
                if b["stale"]:
                    rules.append(("stnum_regression", 1.0))
                if b["dup"]:
                    rules.append(("stnum_replay", 1.0))
                if b["mms_write"]:
                    rules.append(("mms_write_tamper", 1.0))
                if b["mms_flood"]:
                    rules.append(("mms_flood", float(b["syn_count"])))

                # Temporal persistence: require N consecutive above-threshold
                # frames on the same flow. Isolated borderline frames (e.g. a
                # single 0.60 MMS polling packet) are suppressed while a flood
                # still fires within one extra frame interval.
                if b["ml_applicable"]:
                    fk_ml = flows.key(rec)
                    if prob >= threshold:
                        streak = ml_streak.get(fk_ml, 0) + 1
                        ml_streak[fk_ml] = streak
                    else:
                        ml_streak[fk_ml] = 0
                        streak = 0
                    if (streak >= args.persistence
                            and b["seen"] >= args.warmup_frames):
                        rules.append(("ml_model", float(prob)))

                for rule, score in rules:
                    fk = (rec.get("src"), rec.get("appid"), rule)
                    now = time.time()
                    if now - last_alert.get(fk, 0) < args.cooldown_ms / 1000.0:
                        continue
                    last_alert[fk] = now

                    # Latency is derived from kernel RX timestamps, not wall clock,
                    # so it is comparable with the captured pcap. A burst is a run
                    # of frames on the same flow with no gap longer than
                    # BURST_GAP_S; the burst start is the first frame of that run.
                    bk = (rec.get("src"), rec.get("appid"), rec.get("proto"))
                    t_ns = b["t_ns"]
                    first_ns = burst_first_ns.get(bk)
                    if first_ns is None or (t_ns - first_ns) / 1e9 > BURST_GAP_S:
                        first_ns = t_ns
                        burst_first_ns[bk] = first_ns
                    burst_latency_ms = (t_ns - first_ns) / 1e6
                    processing_ms = (now - t_ns / 1e9) * 1000.0

                    alerts += 1
                    payload = {
                        "type": "alert",
                        "vector": infer_vector(rec, b["stale"] or b["dup"],
                                               b["mms_write"], b["mms_flood"]),
                        "scenario": "live",
                        "rule": rule,
                        "score": round(score, 4),
                        # time from the first frame of this burst to the alert,
                        # both taken from kernel RX timestamps
                        "detect_latency_ms": round(burst_latency_ms, 3),
                        # sensor-side cost: kernel frame time -> alert emitted
                        "processing_ms": round(processing_ms, 3),
                        "trigger_t_ns": t_ns,
                        "burst_first_t_ns": first_ns,
                        "iface": rec.get("iface"),
                        "src": rec.get("src"),
                        "appid": rec.get("appid"),
                        "mms_ref": b.get("mms_ref"),
                        "ts_ns": t_ns,
                    }
                    try:
                        alert_sock.sendto(json.dumps(payload).encode(), dest)
                    except Exception:  # noqa: BLE001
                        pass
                    print("[ALERT] %s vector=%s score=%.3f burst=%.1fms proc=%.1fms src=%s appid=%s ref=%s"
                          % (rule, payload["vector"], score,
                             payload["detect_latency_ms"], payload["processing_ms"],
                             rec.get("src"), rec.get("appid"),
                             b.get("mms_ref") or "-"), flush=True)
                    break

        now = time.time()
        if now >= next_heartbeat:
            hb = {
                "type": "heartbeat",
                "model": "stage6/%s-%s" % (meta.get("features"), meta.get("model")),
                "threshold": round(threshold, 4),
                "processed_frames": processed,
                "alerts": alerts,
                "uptime_s": int(now - started),
                "pps": round(window_count / max(1e-6, now - window_start), 1),
            }
            try:
                alert_sock.sendto(json.dumps(hb).encode(), dest)
            except Exception:  # noqa: BLE001
                pass
            next_heartbeat = now + args.heartbeat_s

        if now >= next_stats:
            print("[STATS] frames=%d alerts=%d pps=%.1f"
                  % (processed, alerts, window_count / max(1e-6, now - window_start)),
                  flush=True)
            window_count = 0
            window_start = now
            next_stats = now + args.stats_s

    print("IDS sensor stopping: frames=%d alerts=%d" % (processed, alerts), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
