import json
import html
from datetime import datetime
from risk import calculate_score, get_advice          

COLORS = {"Low": "#2e7d32", "Medium": "#f9a825",
          "High": "#ef6c00", "Critical": "#c62828"}

def save_json(results, filename="report.json"):
    with open(filename, "w") as f:
        json.dump(results, f, indent=2)

def save_html(results, filename="report.html"):
    rows = ""
    details = ""

    for host in results:
        # Port table rows
        for p in host["ports"]:
            color = COLORS[p["risk"]]
            rows += (f"<tr><td>{host['ip']}</td><td>{p['port']}</td>"
                     f"<td>{p['service']}</td><td>{html.escape(p['banner'])}</td>"
                     f"<td style='color:{color};font-weight:bold'>{p['risk']}</td>"
                     f"<td>{html.escape(p['note'])}</td>"
                     f"<td>{get_advice(p['port'])}</td></tr>")   

        # Extra details per host
        details += f"<h2>Extra details: {host['ip']}</h2>"

        if host.get("dns"):
            details += "<h3>DNS Records</h3><ul>"
            for rtype, values in host["dns"].items():
                shown = html.escape(", ".join(values)) if values else "none"
                details += f"<li><b>{rtype}</b>: {shown}</li>"
            details += "</ul>"

        if host.get("ssl"):
            s = host["ssl"]
            details += "<h3>SSL Certificate</h3><ul>"
            for key, value in s.items():
                details += f"<li><b>{key}</b>: {html.escape(str(value))}</li>"
            details += "</ul>"

        if host.get("headers"):
            details += "<h3>HTTP Security Headers</h3>"
            for url, h in host["headers"].items():
                if h is None:
                    details += f"<p><b>{url}</b>: could not connect</p>"
                else:
                    missing = ", ".join(h["missing"]) or "none"
                    details += (f"<p><b>{url}</b><br>"
                                f"Missing: <span style='color:#c62828'>{missing}</span></p>")

    
    score, grade = calculate_score([p["risk"] for h in results for p in h["ports"]])

    page = f"""<html><head><title>Scan Report</title>
    <style>body{{font-family:Arial;margin:30px}}
    table{{border-collapse:collapse;width:100%}}
    td,th{{border:1px solid #ccc;padding:8px;text-align:left}}
    th{{background:#222;color:white}}</style></head><body>
    <h1>Network Security Assessment Report</h1>
    <p>Generated: {datetime.now():%Y-%m-%d %H:%M}</p>
    <h2>Overall Risk Score: {score}/100 ({grade})</h2>
    <table><tr><th>Host</th><th>Port</th><th>Service</th>
    <th>Banner</th><th>Risk</th><th>Notes</th><th>Fix Advice</th></tr>{rows}</table>
    {details}
    </body></html>"""                                   
    with open(filename, "w") as f:
        f.write(page)