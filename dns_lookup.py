import dns.resolver

def dns_lookup(domain):
    results = {}
    for record_type in ["A", "MX", "NS", "TXT"]:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            results[record_type] = [str(r) for r in answers]
        except Exception:
            results[record_type] = []
    return results

if __name__ == "__main__":
    print(dns_lookup("scanme.nmap.org"))