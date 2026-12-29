import socket
import threading
import time

BANNERS = {
    21: b"220 (vsftpd 2.3.4)\r\n",       # old FTP -> Critical
    23: b"Telnet service ready\r\n",      # Telnet -> Critical
    25: b"220 mail ESMTP Postfix\r\n",    # SMTP -> Medium
    3306: b"5.0.51a-MySQL\r\n",           # MySQL -> Medium
}

def serve(port, banner):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
    except OSError as e:
        print(f"[!] Could not open port {port}: {e}")
        return
    s.listen(5)
    print(f"[+] Fake service listening on port {port}")
    while True:
        conn, _ = s.accept()
        conn.sendall(banner)
        conn.close()

for port, banner in BANNERS.items():
    threading.Thread(target=serve, args=(port, banner), daemon=True).start()

print("Press Ctrl + C to stop.")
try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    print("\nStopped.")