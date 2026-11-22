import socket, time, random, json, os

# Simple UDP sender that simulates packet loss and logs statistics
HOST = '127.0.0.1'
PORT = 6000
PACKETS = 1000
INTERVAL = 0.05  # 50 ms between packets (~20 Hz)
LOSS_RATES = [0.0, 0.1, 0.3, 0.5]

results = {}

for loss in LOSS_RATES:
    sent = 0
    received = 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    # start a dummy receiver in same process (non‑blocking)
    recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    recv_sock.bind((HOST, PORT))
    recv_sock.setblocking(False)
    start = time.time()
    for i in range(PACKETS):
        # simulate loss
        if random.random() >= loss:
            msg = json.dumps({"seq": i, "ts": time.time()}).encode()
            sock.sendto(msg, (HOST, PORT))
            sent += 1
        # try to receive any pending packets
        try:
            data, _ = recv_sock.recvfrom(1024)
            received += 1
        except BlockingIOError:
            pass
        time.sleep(INTERVAL)
    # drain remaining packets
    time.sleep(1)
    while True:
        try:
            recv_sock.recvfrom(1024)
            received += 1
        except BlockingIOError:
            break
    duration = time.time() - start
    loss_percent = (sent - received) / sent * 100 if sent else 0
    results[loss] = {"sent": sent, "received": received, "loss_%": round(loss_percent, 2), "duration_s": round(duration, 2)}
    sock.close()
    recv_sock.close()

out_path = os.path.join(os.path.dirname(__file__), "packet_loss_stress_results.json")
with open(out_path, "w") as f:
    json.dump(results, f, indent=2)
print('Stress test completed. Results saved to', out_path)

