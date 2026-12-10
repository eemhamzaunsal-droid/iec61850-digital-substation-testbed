#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""range/run_campaign.py - Scenario orchestrator for the cyber-physical range.

Runs on the VM HOST (Python 3.8+). It:

  1. Starts the passive sensor container (--net=host --cap-add=NET_RAW),
     which writes a pcap + per-frame JSONL into a temp directory.
  2. Walks the scenario timeline and writes timestamped events to
     events.jsonl (phase_start / phase_end / attack_start / attack_end / note).
  3. Stops the sensor and copies every artifact into runs/<run_id>/.
  4. Calls range/label.py to build ground_truth.csv.

This script never sends traffic itself. Optional "exec" actions run a command
(e.g. inside the attacker container) at a given offset inside a phase.

Kullanim:
  docker-compose up -d
  python3 range/run_campaign.py --scenario range/scenarios/normal_10s.json --trial 1
"""
from __future__ import print_function

import argparse
import datetime
import json
import os
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(HERE)
RUNS_DIR = os.path.join(PROJECT_ROOT, "runs")
SENSOR_SRC = os.path.join(HERE, "sensor.py")
DEFAULT_IMAGE = "linux_files_power_simulator"
DEFAULT_TMP_ROOT = os.path.join("/tmp", "range")


def now_ns():
    return time.time_ns()


def iso_now():
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def sh(cmd, check=True, timeout=None):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       universal_newlines=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("komut basarisiz (%d): %s\n%s"
                           % (p.returncode, " ".join(cmd), p.stdout))
    return p


def docker_info():
    try:
        p = sh(["docker", "version", "--format", "{{.Server.Version}}"],
               check=False, timeout=20)
        return p.returncode == 0, (p.stdout or "").strip()
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)


def wait_ready(tmp_dir, cname, timeout_s):
    ready = os.path.join(tmp_dir, "ready")
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if os.path.exists(ready):
            try:
                with open(ready) as fh:
                    raw = fh.read().strip()
                if raw:
                    return int(raw)
            except Exception:
                pass
        running = sh(["docker", "inspect", "-f", "{{.State.Running}}", cname],
                     check=False).stdout.strip()
        if running == "false":
            logs = sh(["docker", "logs", cname], check=False).stdout
            raise RuntimeError("sensor konteyneri erken kapandi.\n--- docker logs ---\n%s"
                               % logs)
        time.sleep(0.05)
    logs = sh(["docker", "logs", cname], check=False).stdout
    raise RuntimeError("sensor 'ready' isareti gelmedi (%.0fs).\n--- docker logs ---\n%s"
                       % (timeout_s, logs))


def load_scenario(path):
    with open(path) as fh:
        sc = json.load(fh)
    phases = sc.get("phases") or []
    if not phases:
        raise RuntimeError("senaryoda 'phases' bos")
    for ph in phases:
        ph.setdefault("name", "phase")
        ph.setdefault("duration_s", 10.0)
        ph.setdefault("label", "NORMAL")
        ph.setdefault("actions", [])
    sc.setdefault("ifaces", ["enp0s3.10", "enp0s3.20", "enp0s3.30"])
    return sc


def collect_files(root):
    out = []
    for dirpath, _dn, filenames in os.walk(root):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                size = os.path.getsize(full)
            except OSError:
                size = -1
            out.append({"name": rel, "size": size})
    out.sort(key=lambda x: x["name"])
    return out


def main():
    ap = argparse.ArgumentParser(description="scenario orchestrator")
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--trial", type=int, default=1)
    ap.add_argument("--image", default=DEFAULT_IMAGE)
    ap.add_argument("--tmp-root", default=DEFAULT_TMP_ROOT)
    ap.add_argument("--ready-timeout", type=float, default=30.0)
    ap.add_argument("--no-label", action="store_true")
    ap.add_argument("--attack-log",
                    default=os.path.join(PROJECT_ROOT, "logs", "attack_log.csv"))
    ap.add_argument("--allow-missing-iface", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    scenario_path = os.path.abspath(args.scenario)
    sc = load_scenario(scenario_path)
    name = sc.get("name") or os.path.splitext(os.path.basename(scenario_path))[0]
    phases = sc["phases"]
    ifaces = sc["ifaces"]
    total = sum(float(p["duration_s"]) for p in phases)

    if not os.path.isfile(SENSOR_SRC):
        print("HATA: sensor.py bulunamadi: %s" % SENSOR_SRC)
        return 2

    missing = [i for i in ifaces if not os.path.exists("/sys/class/net/%s" % i)]
    if missing and not args.allow_missing_iface:
        print("HATA: arayuz(ler) yok: %s" % ", ".join(missing))
        print("      docker-compose up -d ile macvlan aglarinin kurulu oldugundan emin olun.")
        return 2

    ok, dver = docker_info()
    if not ok:
        print("HATA: docker erisilemiyor: %s" % dver)
        return 2

    run_id = "%s_t%d_%s" % (name, args.trial,
                            datetime.datetime.now().strftime("%Y%m%d-%H%M%S"))
    cname = "range_sensor_%s" % run_id.replace("-", "_")
    tmp_dir = os.path.join(args.tmp_root, run_id)
    run_dir = os.path.join(RUNS_DIR, run_id)

    print("=" * 70)
    print("run_id   : %s" % run_id)
    print("scenario : %s" % name)
    print("trial    : %d" % args.trial)
    print("ifaces   : %s" % ", ".join(ifaces))
    print("sure     : %.1f s (%d faz)" % (total, len(phases)))
    print("image    : %s" % args.image)
    print("=" * 70)

    if args.dry_run:
        for i, ph in enumerate(phases):
            print("  faz %d: %-20s %6.1fs  label=%-12s actions=%d"
                  % (i, ph["name"], float(ph["duration_s"]), ph["label"],
                     len(ph["actions"])))
        print("dry-run: konteyner baslatilmadi.")
        return 0

    shutil.rmtree(tmp_dir, ignore_errors=True)
    os.makedirs(tmp_dir)
    shutil.copy2(SENSOR_SRC, os.path.join(tmp_dir, "sensor.py"))
    shutil.copy2(scenario_path, os.path.join(tmp_dir, "scenario.json"))

    attack_log_start_lines = 0
    try:
        if args.attack_log and os.path.exists(args.attack_log):
            with open(args.attack_log, "r", errors="replace") as fh:
                attack_log_start_lines = sum(1 for _ in fh)
    except Exception:
        attack_log_start_lines = 0

    sensor_dur = total + 10.0
    cmd = [
        "docker", "run", "-d",
        "--name", cname,
        "--net=host",
        "--cap-add=NET_RAW",
        "-v", "%s:/out:rw" % tmp_dir,
        args.image,
        "python3", "/out/sensor.py",
        "--ifaces", ",".join(ifaces),
        "--out", "/out",
        "--duration", "%.1f" % sensor_dur,
    ]
    print("sensor baslatiliyor: %s" % " ".join(cmd))
    sh(["docker", "rm", "-f", cname], check=False)
    sh(cmd)

    events_path = os.path.join(tmp_dir, "events.jsonl")
    events_f = open(events_path, "w")

    def emit(kind, **kw):
        rec = {"t_ns": now_ns(), "kind": kind}
        rec.update(kw)
        events_f.write(json.dumps(rec, separators=(",", ":")) + "\n")
        events_f.flush()
        print("[event] %-12s %s" % (kind, json.dumps(kw, ensure_ascii=False)))

    def run_action(act, phase_name, idx):
        typ = act.get("type", "note")
        if typ == "note":
            emit("note", phase=phase_name, action_index=idx,
                 text=act.get("text", ""))
            return
        if typ in ("exec", "docker_exec"):
            cont = act["container"]
            ccmd = list(act["cmd"])
            emit("attack_start", phase=phase_name, action_index=idx,
                 container=cont, cmd=ccmd)
            p = sh(["docker", "exec", cont] + ccmd, check=False)
            emit("attack_end", phase=phase_name, action_index=idx,
                 returncode=p.returncode, output_tail=(p.stdout or "")[-400:])
            return
        if typ == "host":
            ccmd = list(act["cmd"])
            emit("host_start", phase=phase_name, action_index=idx, cmd=ccmd)
            p = sh(ccmd, check=False)
            emit("host_end", phase=phase_name, action_index=idx,
                 returncode=p.returncode, output_tail=(p.stdout or "")[-400:])
            return
        if typ == "command":
            cont = act.get("container")
            ccmd = list(act["cmd"])
            emit("command_start", phase=phase_name, action_index=idx,
                 container=cont, cmd=ccmd)
            if cont:
                p = sh(["docker", "exec", cont] + ccmd, check=False)
            else:
                p = sh(ccmd, check=False)
            emit("command_end", phase=phase_name, action_index=idx,
                 returncode=p.returncode, output_tail=(p.stdout or "")[-300:])
            return
        if typ == "docker_start":
            sh(["docker", "start", act["container"]], check=False)
            emit("docker_start", phase=phase_name, action_index=idx,
                 container=act["container"])
            return
        if typ == "docker_stop":
            sh(["docker", "stop", act["container"]], check=False)
            emit("docker_stop", phase=phase_name, action_index=idx,
                 container=act["container"])
            return
        emit("note", phase=phase_name, action_index=idx,
             text="bilinmeyen action tipi: %s" % typ)

    t0_ns = None
    error = None
    try:
        t0_ns = wait_ready(tmp_dir, cname, args.ready_timeout)
        print("sensor hazir, t0_ns=%d" % t0_ns)

        emit("run_start", run_id=run_id, scenario=name, trial=args.trial,
             t0_ns=t0_ns, image=args.image, ifaces=ifaces)

        mono_start = time.monotonic()

        def mono_until(offset_s):
            dt = (mono_start + offset_s) - time.monotonic()
            if dt > 0:
                time.sleep(dt)

        offset = 0.0
        for idx, ph in enumerate(phases):
            emit("phase_start", phase=ph["name"], label=ph["label"],
                 index=idx, offset_s=round(offset, 3))
            actions = sorted(ph["actions"], key=lambda a: float(a.get("at_s", 0.0)))
            for ai, act in enumerate(actions):
                mono_until(offset + float(act.get("at_s", 0.0)))
                run_action(act, ph["name"], ai)
            mono_until(offset + float(ph["duration_s"]))
            emit("phase_end", phase=ph["name"], label=ph["label"],
                 index=idx, offset_s=round(offset + float(ph["duration_s"]), 3))
            offset += float(ph["duration_s"])

        emit("run_end", run_id=run_id, t_end_ns=now_ns())
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        print("HATA (timeline): %s" % error)
    finally:
        events_f.close()
        print("sensor durduruluyor...")
        sh(["docker", "stop", "-t", "5", cname], check=False)
        logs = sh(["docker", "logs", cname], check=False).stdout
        try:
            with open(os.path.join(tmp_dir, "sensor.log"), "w") as fh:
                fh.write(logs)
        except Exception:
            pass
        sh(["docker", "rm", "-f", cname], check=False)

    attack_log_new = 0
    try:
        if args.attack_log and os.path.exists(args.attack_log):
            with open(args.attack_log, "r", errors="replace") as fh:
                all_lines = fh.readlines()
            new_lines = all_lines[attack_log_start_lines:]
            attack_log_new = len(new_lines)
            with open(os.path.join(tmp_dir, "attack_log.csv"), "w") as fh:
                fh.writelines(new_lines)
    except Exception as exc:
        print("attack log kopyalanamadi: %s" % exc)

    summary = {}
    sp = os.path.join(tmp_dir, "sensor_summary.json")
    if os.path.exists(sp):
        try:
            with open(sp) as fh:
                summary = json.load(fh)
        except Exception:
            summary = {}

    if os.path.isdir(run_dir):
        shutil.rmtree(run_dir, ignore_errors=True)
    os.makedirs(RUNS_DIR, exist_ok=True)
    shutil.copytree(tmp_dir, run_dir, dirs_exist_ok=True)
    print("kayitlar kopyalandi: %s" % run_dir)

    label_rc = None
    label_tail = ""
    if not args.no_label:
        label_py = os.path.join(HERE, "label.py")
        p = sh([sys.executable, label_py, "--run-dir", run_dir], check=False)
        label_rc = p.returncode
        label_tail = (p.stdout or "")[-800:]
        print(label_tail)

    manifest = {
        "run_id": run_id,
        "scenario": name,
        "scenario_path": scenario_path,
        "trial": args.trial,
        "created_iso": iso_now(),
        "host": socket.gethostname(),
        "image": args.image,
        "docker_server_version": dver,
        "ifaces": ifaces,
        "ifaces_missing": missing,
        "t0_ns": t0_ns,
        "duration_requested_s": total,
        "duration_sensor_actual_s": summary.get("duration_s"),
        "sensor_total_packets": summary.get("total_packets"),
        "sensor_counts": summary.get("counts"),
        "sensor_warnings": summary.get("warnings"),
        "timestamp_kernel": summary.get("timestamp_kernel"),
        "timestamp_userspace": summary.get("timestamp_userspace"),
        "attack_log_new_lines": attack_log_new,
        "label_returncode": label_rc,
        "label_output_tail": label_tail,
        "error": error,
        "files": collect_files(run_dir),
    }
    with open(os.path.join(run_dir, "manifest.json"), "w") as fh:
        json.dump(manifest, fh, indent=1, ensure_ascii=False)

    print("=" * 70)
    print("TAMAM: %s" % run_dir)
    print("  toplam paket : %s" % summary.get("total_packets"))
    print("  ground_truth : %s" % os.path.join(run_dir, "ground_truth.csv"))
    print("=" * 70)
    if error:
        print("KOSU HATALI: %s" % error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
