from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO
import threading
import socket
import json
import time
import sqlite3
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'scada-premium-secret'
socketio = SocketIO(app, cors_allowed_origins="*")

# --- KONFİGÜRASYON ---
TELEMETRY_PORT = 5007
DB_FILE = "scada_history.db"

# --- VERİTABANI (HISTORIAN) ---
def init_db():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS events 
                 (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                  timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, 
                  source TEXT, 
                  event_type TEXT, 
                  details TEXT)''')
    conn.commit()
    conn.close()

def log_event(source, event_type, details):
    try:
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("INSERT INTO events (source, event_type, details) VALUES (?, ?, ?)",
                  (source, event_type, json.dumps(details)))
        conn.commit()
        conn.close()
        # Arayüze log gönder
        socketio.emit('new_log', {"source": source, "type": event_type, "details": details, "time": time.ctime()})
    except Exception as e:
        print(f"DB Error: {e}")

# --- SİSTEM DURUMU ---
system_state = {
    "machines": {
        "MU": {"status": "OFFLINE", "last_seen": 0, "details": {}},
        "PROT": {"status": "OFFLINE", "last_seen": 0, "details": {}},
        "BCU": {"status": "OFFLINE", "last_seen": 0, "details": {}}
    }
}

def telemetry_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", TELEMETRY_PORT))
    print(f"📡 [SCADA] Telemetri dinleniyor (Port: {TELEMETRY_PORT})...")

    while True:
        try:
            data, addr = sock.recvfrom(1024)
            payload = json.loads(data.decode('utf-8'))
            m_id = payload.get("id")
            
            if m_id in system_state["machines"]:
                prev_status = system_state["machines"][m_id]["status"]
                system_state["machines"][m_id]["status"] = "ONLINE"
                system_state["machines"][m_id]["last_seen"] = time.time()
                system_state["machines"][m_id]["details"] = payload.get("data", {})
                
                if prev_status == "OFFLINE":
                    log_event(m_id, "CONNECTION", "Machine came online")
                
                socketio.emit('telemetry_update', system_state["machines"])
        except Exception as e:
            print(f"Telemetry error: {e}")

def watch_dog():
    while True:
        now = time.time()
        for m_id, info in system_state["machines"].items():
            if info["status"] == "ONLINE" and (now - info["last_seen"] > 5):
                system_state["machines"][m_id]["status"] = "OFFLINE"
                log_event(m_id, "CONNECTION", "Machine lost connection (Timeout)")
                socketio.emit('telemetry_update', system_state["machines"])
        time.sleep(2)

@app.route('/')
def index():
    return render_template('scada_index.html')

@app.route('/logs')
def get_logs():
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT 50")
    logs = c.fetchall()
    conn.close()
    return jsonify(logs)

@socketio.on('connect')
def handle_connect():
    socketio.emit('telemetry_update', system_state["machines"])

if __name__ == '__main__':
    init_db()
    threading.Thread(target=telemetry_listener, daemon=True).start()
    threading.Thread(target=watch_dog, daemon=True).start()
    socketio.run(app, host='0.0.0.0', port=5000)
