import socket
import random
import time
import threading

# Seulement 3 machines (pour être sûr d’avoir ≥ 3 IP sources)
TARGETS = ["10.0.1.10", "10.0.1.20", "10.0.1.1"]

# 15 ports distincts (< 20)
PORTS = [4000, 4001, 4002, 4003, 4004, 4005, 4006, 4007,
         4008, 4009, 4010, 4011, 4012, 4013, 4014]

def send_packet():
    target = random.choice(TARGETS)
    port = random.choice(PORTS)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        s.connect((target, port))
        s.send(b"X" * 100)
        s.close()
        print(f"[+] {target}:{port}")
    except:
        pass

print("[*] Lancement du trafic Zero-Day")
print("[*] Volume : 150 connexions/cycle, 3 machines, 15 ports")
print("[*] Appuyez sur Ctrl+C pour arrêter")

while True:
    threads = []
    for _ in range(400):
        t = threading.Thread(target=send_packet)
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    time.sleep(2)