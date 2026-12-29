import argparse
import ipaddress
import time
from rich.progress import track

from host_discovery import is_alive
from port_scanner import scan_ports
from banner_grabber import grab_banner
from risk import rate_port
from report import save_json, save_html
from dns_lookup import dns_lookup
from ssl_check import check_ssl
from headers_check import check_headers
from cve_checker import find_cves
from database import init_db, save_scan
from pdf_report import save_pdf
from alert import send_alert

WEB_PORTS = {80: "http", 443: "https", 8000: "http", 8080: "http"}

PROFILES = {
    "quick": "21,22,23,25,53,80,110,139,143,443,445,3306,3389,8080",
    "web": "80,443,8000,8080,8443",
    "full": "1-1024",
}

def is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False

def main():
    parser = argparse.ArgumentParser(description="Network Recon Framework")
    parser.add_argument("target", help="IP, domain, or network e.g. 192.168.1.0/24")
    parser.add_argument("--ports", default=None, help="e.g. 1-1024 or 22,80,443")
    parser.add_argument("--profile", choices=PROFILES, help="quick, web, or full")
    parser.add_argument("--output", default="report",
                        help="report file name without extension")
    parser.add_argument("--pdf", action="store_true", help="also create a PDF report")
    parser.add_argument("--alert", action="store_true",
                        help="email an alert if Critical findings exist")
    parser.add_argument("--confirm", action="store_true",
                        help="Confirm you are authorized to scan this target")
    args = parser.parse_args()

    if not args.confirm:
        print("[!] Only scan systems you own or have permission to test.")
        print("[!] Re-run with --confirm to proceed.")
        return

    ports_text = args.ports or PROFILES.get(args.profile, "1-1024")
    if "-" in ports_text:
        start, end = ports_text.split("-")
        ports = range(int(start), int(end) + 1)
    else:
        ports = [int(p) for p in ports_text.split(",")]

    if "/" in args.target:
        hosts = [str(ip) for ip in ipaddress.ip_network(args.target, strict=False).hosts()]
    else:
        hosts = [args.target]

    init_db()
    start_time = time.time()
    results = []

    for ip in track(hosts, description="Scanning hosts..."):
        if not is_alive(ip):
            continue

        host_data = {"ip": ip, "ports": [], "dns": None, "ssl": None, "headers": {}}

        if not is_ip(ip):
            host_data["dns"] = dns_lookup(ip)

        open_ports = scan_ports(ip, ports)
        for port in open_ports:
            banner = grab_banner(ip, port)
            service, risk, note = rate_port(port, banner)
            cves = find_cves(banner)
            if cves:
                note += " | " + ", ".join(cves)
            print(f"[+] {ip}:{port}/tcp open  {service}  [{risk}]")
            host_data["ports"].append({"port": port, "service": service,
                                       "banner": banner, "risk": risk, "note": note})

            if port == 443:
                host_data["ssl"] = check_ssl(ip, port)

            if port in WEB_PORTS:
                url = f"{WEB_PORTS[port]}://{ip}:{port}"
                host_data["headers"][url] = check_headers(url)

        results.append(host_data)

    duration = round(time.time() - start_time, 2)
    print(f"[✓] Scan took {duration} seconds")

    save_json(results, f"{args.output}.json")
    save_html(results, f"{args.output}.html")
    print(f"[✓] Saved {args.output}.html and {args.output}.json")

    if args.pdf:
        save_pdf(results, f"{args.output}.pdf")
        print(f"[✓] PDF saved as {args.output}.pdf")

    scan_id = save_scan(args.target, results, duration)
    print(f"[✓] Saved to database as scan #{scan_id}")

    if args.alert:
        critical = [(h["ip"], p) for h in results
                    for p in h["ports"] if p["risk"] == "Critical"]
        if critical:
            send_alert(critical, args.target)
        else:
            print("[*] No Critical findings, so no alert sent.")

if __name__ == "__main__":
    main()