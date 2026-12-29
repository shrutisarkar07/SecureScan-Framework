import requests

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
]

def check_headers(url):
    try:
        response = requests.get(url, timeout=5)
    except requests.RequestException:
        return None
    present = [h for h in SECURITY_HEADERS if h in response.headers]
    missing = [h for h in SECURITY_HEADERS if h not in response.headers]
    return {"present": present, "missing": missing}

if __name__ == "__main__":
    print(check_headers("https://example.com"))