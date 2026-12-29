import os
import smtplib
from email.message import EmailMessage


def send_alert(critical, target):
    """critical is a list of (ip, port_info) pairs."""
    sender = os.environ.get("ALERT_EMAIL")
    password = os.environ.get("ALERT_PASSWORD")
    receiver = os.environ.get("ALERT_TO", sender)

    if not sender or not password:
        print("[!] Email not configured. Set ALERT_EMAIL and ALERT_PASSWORD first.")
        return False

    lines = [f"Critical findings for target: {target}", ""]
    for ip, p in critical:
        lines.append(f"- {ip}:{p['port']} ({p['service']}) {p['note']}")

    msg = EmailMessage()
    msg["Subject"] = f"[SECURESCAN FRAMEWORK] {len(critical)} Critical finding(s) on {target}"
    msg["From"] = sender
    msg["To"] = receiver
    msg.set_content("\n".join(lines))

    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=15) as server:
            server.login(sender, password)
            server.send_message(msg)
        print(f"[✓] Alert email sent to {receiver}")
        return True
    except Exception as e:
        print(f"[!] Could not send email: {e}")
        return False