from flask import Flask, render_template
from flask_socketio import SocketIO
import threading
import os
import platform
import subprocess
import time
import json
import socket

app = Flask(__name__)
app.config['SECRET_KEY'] = 'scada-secret'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

# Konfigurasyon
CONFIG_FILE = "network_config.json"
TELEMETRY_PORT = 5007
IDS_ALARM_PORT = 5010
IDS_MAX_ALERTS = 50

def get_config():
    try:
        with open(CONFIG_FILE, "r") as f:
            return json.load(f)
    except:
        return {"LINUX_1_IP": "192.168.1.15", "LINUX_2_IP": "192.168.1.16", "LINUX_3_IP": "192.168.1.17"}

config = get_config()

# Global Sistem Durumu
system_state = {
    "v_hv": 0, "i_hv": 0, "v_mv": 0, "i_f1": 0, "i_f2": 0,
    "v_b3": 0.0, "v_b4": 0.0, "i_3_4": 0.0,
    "p_f1": 0.0, "q_f1": 0.0, "p_f2": 0.0, "q_f2": 0.0,
    "loss_mw": 0.0, "efficiency": 100.0,
    "cos_phi_f1": 1.0, "cos_phi_f2": 1.0,
    "rtt": 0.0, "bfp_cd": 0.15,
    "sv_pps": 0, "goose_pps": 0, "mms_pps": 0,
    "breakers": {
        "F1": "CLOSED"
    },
    "machines": {
        "MU": {"status": "OFFLINE", "last_seen": 0, "details": {}},
        "PROT": {"status": "OFFLINE", "last_seen": 0, "details": {}},
        "BCU": {"status": "OFFLINE", "last_seen": 0, "details": {}}
    },
    "ids": {
        "status": "OFFLINE",
        "last_seen": 0,
        "alerts_total": 0,
        "by_vector": {},
        "by_scenario": {},
        "last_alert": None,
        "recent": [],
        "model": None,
        "threshold": None,
        "processed_frames": 0,
        "uptime_s": 0
    }
}

def ids_listener():
    """ids_sensor konteynerinden gelen canli alarm/istatistik paketlerini dinler."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", IDS_ALARM_PORT))
    print("[IDS] Canli alarm portu dinleniyor (UDP %d)" % IDS_ALARM_PORT)

    while True:
        try:
            data, addr = sock.recvfrom(65535)
            payload = json.loads(data.decode("utf-8"))
            ids = system_state["ids"]

            if payload.get("type") == "heartbeat":
                ids["status"] = "ONLINE"
                ids["last_seen"] = time.time()
                ids["model"] = payload.get("model", ids["model"])
                ids["threshold"] = payload.get("threshold", ids["threshold"])
                ids["processed_frames"] = payload.get("processed_frames", ids["processed_frames"])
                ids["uptime_s"] = payload.get("uptime_s", ids["uptime_s"])
            elif payload.get("type") == "alert":
                ids["status"] = "ONLINE"
                ids["last_seen"] = time.time()
                ids["alerts_total"] = ids.get("alerts_total", 0) + 1

                vec = payload.get("vector", "unknown")
                scen = payload.get("scenario", "unknown")
                ids.setdefault("by_vector", {})
                ids.setdefault("by_scenario", {})
                ids["by_vector"][vec] = ids["by_vector"].get(vec, 0) + 1
                ids["by_scenario"][scen] = ids["by_scenario"].get(scen, 0) + 1

                alert = {
                    "t": time.time(),
                    "vector": vec,
                    "scenario": scen,
                    "rule": payload.get("rule", ""),
                    "score": payload.get("score"),
                    "detect_latency_ms": payload.get("detect_latency_ms"),
                    "iface": payload.get("iface"),
                    "src": payload.get("src"),
                    "appid": payload.get("appid"),
                }
                ids["last_alert"] = alert
                recent = ids.get("recent", [])
                recent.insert(0, alert)
                ids["recent"] = recent[:IDS_MAX_ALERTS]

            socketio.emit("ids_update", ids)
        except Exception as e:
            print("IDS listener error: %s" % e)

def ids_offline_checker():
    """5 saniye heartbeat gelmezse IDS'i OFFLINE yapar."""
    while True:
        ids = system_state["ids"]
        if ids.get("last_seen", 0) > 0 and (time.time() - ids["last_seen"] > 5):
            if ids.get("status") != "OFFLINE":
                ids["status"] = "OFFLINE"
                socketio.emit("ids_update", ids)
        time.sleep(2)

def telemetry_listener():
    """Linux makinelerinden gelen detayli durum verilerini dinler"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", TELEMETRY_PORT))
    print(f"📡 [TELEMETRY] Makinelerden veri bekleniyor (Port: {TELEMETRY_PORT})...")

    while True:
        try:
            data, addr = sock.recvfrom(1024)
            payload = json.loads(data.decode('utf-8'))
            m_id = payload.get("id")
            print(f"📡 [TELEMETRY] Received data from {m_id}") # Debug logu
            if m_id in system_state["machines"]:
                system_state["machines"][m_id]["status"] = "ONLINE"
                system_state["machines"][m_id]["last_seen"] = time.time()
                system_state["machines"][m_id]["details"] = payload.get("data", {})
                
                # Telemetri detaylarini ana sisteme düzleştirerek (flat) aktaralım
                tel_data = payload.get("data", {})
                for k, v in tel_data.items():
                    system_state[k] = v
                
                socketio.emit('telemetry_update', system_state["machines"])
                socketio.emit('update', system_state)
        except Exception as e:
            print(f"Telemetry error: {e}")

def offline_checker():
    """10 saniye veri gelmeyen makineyi OFFLINE yapar"""
    while True:
        now = time.time()
        changed = False
        for m_id in system_state["machines"]:
            if system_state["machines"][m_id]["last_seen"] > 0 and (now - system_state["machines"][m_id]["last_seen"] > 5):
                if system_state["machines"][m_id]["status"] != "OFFLINE":
                    system_state["machines"][m_id]["status"] = "OFFLINE"
                    changed = True
        if changed:
            socketio.emit('telemetry_update', system_state["machines"])
        time.sleep(2)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/ids')
def api_ids():
    """Read-only snapshot of the live IDS state (used for verification)."""
    from flask import jsonify
    return jsonify(system_state["ids"])

# Thread'leri baslat (Import edildiginde de calismasi icin)
def start_background_tasks():
    if not hasattr(app, "_threads_started"):
        threading.Thread(target=telemetry_listener, daemon=True).start()
        threading.Thread(target=offline_checker, daemon=True).start()
        threading.Thread(target=ids_listener, daemon=True).start()
        threading.Thread(target=ids_offline_checker, daemon=True).start()
        app._threads_started = True

@socketio.on('connect')
def handle_connect():
    start_background_tasks() # Ilk baglantida tasklari tetikle
    socketio.emit('telemetry_update', system_state["machines"])
    socketio.emit('ids_update', system_state["ids"])
    socketio.emit('update', system_state)

def update_state(data):
    """streamer.py'den gelen verileri alir"""
    global system_state
    system_state.update(data)
    socketio.emit('update', system_state)

if __name__ == '__main__':
    start_background_tasks()
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, use_reloader=False)
else:
    # Imported by streamer.py: start the listeners even before the first browser
    # connects, so IDS alerts are not dropped.
    start_background_tasks()
