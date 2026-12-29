import socket
from concurrent.futures import ThreadPoolExecutor

def scan_port(ip, port, timeout=1):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port
    except OSError:
        pass
    return None

def scan_ports(ip, ports, threads=100):
    with ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(lambda p: scan_port(ip, p), ports))
    return [p for p in results if p]