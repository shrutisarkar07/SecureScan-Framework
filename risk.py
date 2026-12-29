PORT_RISK = {
    21: ("FTP", "High"),
    22: ("SSH", "Low"),
    23: ("Telnet", "Critical"),
    25: ("SMTP", "Medium"),
    80: ("HTTP", "Low"),
    443: ("HTTPS", "Low"),
    445: ("SMB", "High"),
    3306: ("MySQL", "Medium"),
    3389: ("RDP", "High"),
}

# Known outdated/vulnerable versions (small example database)
BAD_VERSIONS = {
    "vsftpd 2.3.4": "Critical",
    "OpenSSH 4": "High",
    "Apache/2.2": "High",
}

def rate_port(port, banner):
    service, risk = PORT_RISK.get(port, ("Unknown", "Medium"))
    note = ""
    for version, level in BAD_VERSIONS.items():
        if version.lower() in banner.lower():
            risk, note = level, f"Outdated version: {version}"
    return service, risk, note

ADVICE = {
    21: "Disable FTP and use SFTP instead.",
    22: "Use key-based login, disable root login, keep OpenSSH updated.",
    23: "Disable Telnet immediately and use SSH.",
    25: "Require authentication, restrict relaying, enable TLS.",
    80: "Redirect HTTP to HTTPS and add security headers.",
    443: "Use TLS 1.2 or higher and keep the certificate valid.",
    445: "Block SMB from the internet, patch the system, disable SMBv1.",
    3306: "Do not expose the database publicly. Bind it to localhost or use a firewall.",
    3389: "Put RDP behind a VPN, enable NLA, and use strong passwords or MFA.",
}

def get_advice(port):
    return ADVICE.get(port, "Close this port if the service is not needed and keep software updated.")

WEIGHTS = {"Critical": 40, "High": 20, "Medium": 8, "Low": 2}

def calculate_score(risks):
    score = min(100, sum(WEIGHTS.get(r, 0) for r in risks))
    if score >= 80:
        grade = "Critical"
    elif score >= 50:
        grade = "High"
    elif score >= 20:
        grade = "Medium"
    else:
        grade = "Low"
    return score, grade