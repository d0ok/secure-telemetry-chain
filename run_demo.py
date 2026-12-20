import socket, threading, time
from src.sender import Sender
from src.receiver import Receiver, ACCEPTED

KEY, ADDR = b"k" * 32, ("127.0.0.1", 9000)

def rx_loop(stop):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(ADDR); sock.settimeout(0.2)
    rx = Receiver(KEY)
    while not stop.is_set():
        try:
            raw, _ = sock.recvfrom(2048)
        except socket.timeout:
            continue
        res = rx.process(raw)
        print(res.verdict.value, res.frame.seq if res.frame else "-")

stop = threading.Event()
threading.Thread(target=rx_loop, args=(stop,), daemon=True).start()
time.sleep(0.2)

tx = Sender(KEY, 0x12)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(5):
    s.sendto(tx.next(f"batt={7.4 - i*0.01:.2f}V".encode()), ADDR)
    time.sleep(0.1)
dup = tx.next(b"dup"); s.sendto(dup, ADDR); s.sendto(dup, ADDR)
time.sleep(0.5); stop.set()