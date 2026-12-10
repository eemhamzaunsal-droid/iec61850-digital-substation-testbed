#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/sensor.py - pasif L2 yakalayici (host network namespace + AF_PACKET).

Amac : VLAN10/20/30 uzerindeki tum cerceveleri kaydetmek ve cerceve basina
       ozellik cikarmak. Hicbir paket GONDERMEZ.
Calisma: docker run --net=host --cap-add=NET_RAW ...
Girdi : --ifaces enp0s3.10,enp0s3.20,enp0s3.30
Cikti : <out>/capture_<iface>.pcap   (LINKTYPE_ETHERNET)
        <out>/features.jsonl         (cerceve basina JSON)
        <out>/sensor_summary.json
        <out>/ready                  (soketler acildi isareti)

Zaman : mumkunse cekirdek RX zaman damgasi (SO_TIMESTAMPNS) kullanilir;
        alinamazsa userspace okuma zamani ile geri dusulur (sayilir).
Not   : VLAN arayuzleri macvlan ust ebeveyni oldugu icin genelde promisc'tir.
        Degilse uyari yazilir (unicast kacabilir).
"""
import argparse
import json
import os
import select
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
ETH_GOOSE = 0x88B8
ETH_SV = 0x88BA
ETH_VLAN = (0x8100, 0x88A8)
IFF_PROMISC = 0x100
# Linux SO_TIMESTAMPNS; bazi Python surumlerinde tanimli degil -> 35.
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)

_running = True


def _stop(signum, frame):
    global _running
    _running = False


def _anc_timestamp_ns(ancdata):
    """recvmsg ek verisinden cekirdek RX zaman damgasini (ns) cikar."""
    for level, ctype, cdata in ancdata:
        if level == socket.SOL_SOCKET and ctype == SO_TIMESTAMPNS:
            try:
                sec, nsec = struct.unpack("@qq", cdata[:16])
                return sec * 1000000000 + nsec
            except Exception:
                return None
    return None


def _tlv(buf, i):
    """Tek bir BER TLV oku: (tag, value, next_index)."""
    tag = buf[i]
    i += 1
    length = buf[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + length], i + length


def parse_goose(payload):
    """GOOSE basligi (8 bayt) + PDU. Hata olursa sadece appid doner."""
    out = {"appid": struct.unpack(">H", payload[0:2])[0]}
    try:
        _tag, val, _next = _tlv(payload, 8)
        fields = {}
        i = 0
        while i < len(val):
            t, v, i = _tlv(val, i)
            if t not in fields:
                fields[t] = v
        out["gocb_ref"] = fields.get(0x80, b"").decode("latin1", "replace")
        out["go_id"] = fields.get(0x83, b"").decode("latin1", "replace")
        if 0x85 in fields:
            out["st_num"] = int.from_bytes(fields[0x85], "big")
        if 0x86 in fields:
            out["sq_num"] = int.from_bytes(fields[0x86], "big")
        if 0x88 in fields:
            out["conf_rev"] = int.from_bytes(fields[0x88], "big")
        if 0x8A in fields:
            out["entries"] = int.from_bytes(fields[0x8A], "big")
    except Exception as exc:  # bozuk cerceve kaydi yine de tutulur
        out["parse_error"] = str(exc)[:80]
    return out


def parse_frame(pkt, iface, t_ns):
    """Ethernet cercevesini kayda cevir. Cozulemeyen alanlar None kalir."""
    if len(pkt) < 14:
        return None
    rec = {
        "t_ns": t_ns,
        "iface": iface,
        "len": len(pkt),
        "dst": ":".join("%02x" % b for b in pkt[0:6]),
        "src": ":".join("%02x" % b for b in pkt[6:12]),
    }
    off = 12
    eth = struct.unpack(">H", pkt[off:off + 2])[0]
    tags = []
    while eth in ETH_VLAN and len(pkt) >= off + 6:
        tci = struct.unpack(">H", pkt[off + 2:off + 4])[0]
        tags.append({"vid": tci & 0x0FFF, "pcp": tci >> 13})
        eth = struct.unpack(">H", pkt[off + 4:off + 6])[0]
        off += 4
        if len(tags) >= 2:
            break
    off += 2
    rec["eth"] = "0x%04x" % eth
    if tags:
        rec["vlan_vid"] = tags[-1]["vid"]
        rec["vlan_pcp"] = tags[-1]["pcp"]
        if len(tags) > 1:
            rec["vlan_depth"] = len(tags)

    payload = pkt[off:]
    if eth == ETH_GOOSE and len(payload) >= 8:
        rec.update(parse_goose(payload))
        rec["proto"] = "goose"
    elif eth == ETH_SV and len(payload) >= 8:
        rec["appid"] = struct.unpack(">H", payload[0:2])[0]
        rec["proto"] = "sv"
    elif eth == 0x0800 and len(payload) >= 20:
        ihl = (payload[0] & 0x0F) * 4
        proto = payload[9]
        rec["src_ip"] = socket.inet_ntoa(payload[12:16])
        rec["dst_ip"] = socket.inet_ntoa(payload[16:20])
        if proto in (6, 17) and len(payload) >= ihl + 4:
            sport, dport = struct.unpack(">HH", payload[ihl:ihl + 4])
            rec["sport"] = sport
            rec["dport"] = dport
            if proto == 6:
                rec["proto"] = "tcp"
                if len(payload) >= ihl + 14:
                    rec["tcp_flags"] = payload[ihl + 13]
                    rec["tcp_payload"] = len(payload) - ihl - ((payload[ihl + 12] >> 4) * 4)
            else:
                rec["proto"] = "udp"
        else:
            rec["proto"] = "ip-%d" % proto
    else:
        rec["proto"] = "other"
    return rec


class PcapWriter(object):
    """Minimal pcap yazici (stdlib)."""

    def __init__(self, path):
        self.f = open(path, "wb")
        # magic, major, minor, tz, sigfigs, snaplen, linktype=1 (Ethernet)
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))

    def write(self, t_ns, data):
        sec = t_ns // 1000000000
        usec = (t_ns % 1000000000) // 1000
        self.f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        self.f.write(data)

    def close(self):
        try:
            self.f.flush()
            self.f.close()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser(description="pasif L2 sensor")
    ap.add_argument("--ifaces", required=True, help="virgulle ayrilmis arayuz listesi")
    ap.add_argument("--out", required=True, help="cikti klasoru (container ici)")
    ap.add_argument("--duration", type=float, default=10.0, help="saniye")
    args = ap.parse_args()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    os.makedirs(args.out, exist_ok=True)
    ifaces = [x.strip() for x in args.ifaces.split(",") if x.strip()]

    socks = {}
    writers = {}
    warn = []
    opened = []

    for iface in ifaces:
        base = "/sys/class/net/%s" % iface
        if not os.path.exists(base):
            warn.append("%s: arayuz yok" % iface)
            continue
        try:
            flags = int(open(base + "/flags").read().strip(), 16)
        except Exception:
            flags = 0
        if not (flags & IFF_PROMISC):
            warn.append("%s: promisc degil, unicast kacabilir" % iface)
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.bind((iface, 0))
            s.setblocking(False)
            try:
                s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
            except Exception:
                pass
        except Exception as exc:
            warn.append("%s: soket acilamadi (%s)" % (iface, exc))
            continue
        socks[s] = iface
        writers[iface] = PcapWriter(os.path.join(args.out, "capture_%s.pcap" % iface))
        opened.append(iface)

    if not socks:
        print(json.dumps({"error": "hicbir arayuz acilamadi", "warnings": warn}))
        return 2

    feat = open(os.path.join(args.out, "features.jsonl"), "w")
    with open(os.path.join(args.out, "ready"), "w") as fh:
        fh.write(str(time.time_ns()))

    counts = {}
    for iface in opened:
        counts[iface] = {"packets": 0, "goose": 0, "sv": 0, "tcp": 0, "udp": 0, "other": 0}

    t_start = time.time()
    t_end = t_start + args.duration
    total = 0
    pending = dict((i, 0) for i in opened)
    ts_kernel = 0
    ts_userspace = 0

    while _running and time.time() < t_end:
        try:
            ready, _, _ = select.select(list(socks), [], [], 0.2)
        except (OSError, ValueError):
            break
        for s in ready:
            iface = socks[s]
            try:
                pkt, ancdata, _flags, _addr = s.recvmsg(65535, socket.CMSG_SPACE(16))
            except Exception:
                continue
            t_ns = _anc_timestamp_ns(ancdata)
            if t_ns is None:
                t_ns = time.time_ns()
                ts_userspace += 1
            else:
                ts_kernel += 1
            writers[iface].write(t_ns, pkt)
            total += 1
            c = counts[iface]
            c["packets"] += 1
            rec = parse_frame(pkt, iface, t_ns)
            if rec is not None:
                proto = rec.get("proto", "other")
                c[proto] = c.get(proto, 0) + 1
                feat.write(json.dumps(rec, separators=(",", ":")) + "\n")
            pending[iface] += 1
            if pending[iface] >= 500:
                writers[iface].f.flush()
                feat.flush()
                pending[iface] = 0

    for w in writers.values():
        w.close()
    feat.flush()
    feat.close()

    summary = {
        "ifaces": opened,
        "duration_s": round(time.time() - t_start, 3),
        "total_packets": total,
        "counts": counts,
        "warnings": warn,
        "timestamp_kernel": ts_kernel,
        "timestamp_userspace": ts_userspace,
        "ended_ns": time.time_ns(),
    }
    with open(os.path.join(args.out, "sensor_summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
