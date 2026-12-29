import socket
import ssl
from datetime import datetime, timezone

def check_ssl(host, port=443):
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        expiry = expiry.replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
        return {"status": "Valid",
                "expires": expiry.strftime("%Y-%m-%d"),
                "days_left": days_left}
    except ssl.SSLCertVerificationError as e:
        return {"status": "Invalid or expired", "error": e.verify_message}
    except Exception as e:
        return {"status": "Error", "error": str(e)}

if __name__ == "__main__":
    print(check_ssl("google.com"))