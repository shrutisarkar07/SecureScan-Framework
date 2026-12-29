import json
import os

DB_FILE = os.path.join(os.path.dirname(__file__), "cve_db.json")

def load_db():
    try:
        with open(DB_FILE) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}

CVE_DB = load_db()

def find_cves(banner):
    found = []
    for software, cves in CVE_DB.items():
        if software.lower() in banner.lower():
            found.extend(cves)
    return found

if __name__ == "__main__":
    print(find_cves("220 (vsftpd 2.3.4)"))