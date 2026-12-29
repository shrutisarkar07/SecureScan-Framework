import csv
import io
from collections import Counter
from flask import Flask, render_template_string, request, redirect, Response
from database import (init_db, get_scans, get_findings,
                      delete_scan, delete_scans, delete_all_scans)
from risk import calculate_score, get_advice

app = Flask(__name__)
init_db()

PROJECT_NAME = "SECURESCAN FRAMEWORK"
TAGLINE = "Automated Network Reconnaissance & Security Assessment Framework"
LEVELS = ["Critical", "High", "Medium", "Low"]

STYLE = """
<style>
body{font-family:Arial;margin:30px;background:#f5f5f5}
table{border-collapse:collapse;width:100%;background:white;margin-top:10px}
td,th{border:1px solid #ccc;padding:8px;text-align:left}
th{background:#222;color:white}
.Low{color:#2e7d32;font-weight:bold}
.Medium{color:#f9a825;font-weight:bold}
.High{color:#ef6c00;font-weight:bold}
.Critical{color:#c62828;font-weight:bold}
.box{display:inline-block;background:white;padding:15px 25px;margin:5px;
     border-radius:8px;box-shadow:0 1px 3px #aaa}
.banner{background:#222;color:white;padding:20px;margin:-30px -30px 25px -30px}
.banner h1{margin:0}
.banner p{margin:5px 0 0 0;color:#bbb}
.btn{background:#222;color:white;padding:8px 14px;border-radius:5px;
     text-decoration:none;border:none;cursor:pointer;font-size:14px}
.score{font-size:40px;font-weight:bold}
.chartbox{background:white;padding:15px;border-radius:8px;width:320px;
          box-shadow:0 1px 3px #aaa;display:inline-block;vertical-align:top}
</style>
"""

BANNER = '<div class="banner"><h1>{{ name }}</h1><p>{{ tagline }}</p></div>'

HOME = STYLE + "<title>{{ name }}</title>" + BANNER + """
<h2>Scan History</h2>
{% if scans %}
<form action="/delete_selected" method="post"
      onsubmit="return confirm('Delete the selected scans? This cannot be undone.');">
<table>
<tr><th><input type="checkbox" id="all" onclick="toggleAll(this)"></th>
<th>ID</th><th>Time</th><th>Target</th><th>Duration (s)</th><th>Details</th><th>Delete</th></tr>
{% for s in scans %}
<tr>
<td><input type="checkbox" name="ids" value="{{ s['id'] }}"></td>
<td>{{ s['id'] }}</td><td>{{ s['scan_time'] }}</td><td>{{ s['target'] }}</td>
<td>{{ s['duration'] or '-' }}</td>
<td><a href="/scan/{{ s['id'] }}">View findings</a></td>
<td><button class="btn" type="submit" formaction="/delete/{{ s['id'] }}"
     formnovalidate
     onclick="return confirm('Delete scan #{{ s['id'] }}?');">Delete</button></td>
</tr>
{% endfor %}
</table>
<br>
<button class="btn" type="submit">Delete selected</button>
</form>

<form action="/delete_all" method="post" style="display:inline"
      onsubmit="return confirm('Delete ALL scans? This cannot be undone.');">
<button class="btn" style="background:#c62828" type="submit">Delete all scans</button>
</form>

{% if scans|length >= 2 %}
<h2>Compare Two Scans</h2>
<form action="/compare" method="get">
Old scan:
<select name="a">{% for s in scans %}<option value="{{ s['id'] }}">#{{ s['id'] }} - {{ s['scan_time'] }}</option>{% endfor %}</select>
New scan:
<select name="b">{% for s in scans %}<option value="{{ s['id'] }}">#{{ s['id'] }} - {{ s['scan_time'] }}</option>{% endfor %}</select>
<button class="btn" type="submit">Compare</button>
</form>
{% endif %}
{% else %}
<p>No scans yet. Run main.py first.</p>
{% endif %}

<script>
function toggleAll(box) {
  document.querySelectorAll('input[name="ids"]').forEach(c => c.checked = box.checked);
}
</script>
"""

DETAIL = STYLE + "<title>{{ name }} - Scan #{{ scan_id }}</title>" + BANNER + """
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js"></script>
<a href="/">&larr; Back to history</a>
<h2>Scan #{{ scan_id }}</h2>

<div class="box">Overall Risk Score<br>
<span class="score {{ grade }}">{{ score }}/100</span><br>
<span class="{{ grade }}">{{ grade }}</span></div>

<div class="chartbox"><canvas id="riskChart"></canvas></div>
<br><br>
{% for level in levels %}
<div class="box"><span class="{{ level }}">{{ level }}</span>: {{ counts.get(level, 0) }}</div>
{% endfor %}
<br><br>
<a class="btn" href="/scan/{{ scan_id }}/csv">Download CSV</a>

<table>
<tr><th>Host</th><th>Port</th><th>Service</th><th>Banner</th><th>Risk</th><th>Notes</th><th>Fix Advice</th></tr>
{% for f in findings %}
<tr><td>{{ f['ip'] }}</td><td>{{ f['port'] }}</td><td>{{ f['service'] }}</td>
<td>{{ f['banner'] }}</td><td class="{{ f['risk'] }}">{{ f['risk'] }}</td>
<td>{{ f['note'] }}</td><td>{{ advice[f['port']] }}</td></tr>
{% endfor %}
</table>

<script>
const data = {{ chart_data|tojson }};
new Chart(document.getElementById('riskChart'), {
  type: 'doughnut',
  data: {
    labels: data.labels,
    datasets: [{ data: data.values,
                 backgroundColor: ['#c62828', '#ef6c00', '#f9a825', '#2e7d32'] }]
  },
  options: { plugins: { title: { display: true, text: 'Findings by Risk Level' } } }
});
</script>
"""

COMPARE = STYLE + "<title>{{ name }} - Compare</title>" + BANNER + """
<a href="/">&larr; Back to history</a>
<h2>Comparing Scan #{{ a }} (old) with Scan #{{ b }} (new)</h2>

<h3 style="color:#c62828">New open ports ({{ opened|length }})</h3>
{% if opened %}
<table><tr><th>Host</th><th>Port</th><th>Service</th><th>Risk</th></tr>
{% for f in opened %}
<tr><td>{{ f['ip'] }}</td><td>{{ f['port'] }}</td><td>{{ f['service'] }}</td>
<td class="{{ f['risk'] }}">{{ f['risk'] }}</td></tr>
{% endfor %}</table>
{% else %}<p>None</p>{% endif %}

<h3 style="color:#2e7d32">Ports that are now closed ({{ closed|length }})</h3>
{% if closed %}
<table><tr><th>Host</th><th>Port</th><th>Service</th><th>Risk</th></tr>
{% for f in closed %}
<tr><td>{{ f['ip'] }}</td><td>{{ f['port'] }}</td><td>{{ f['service'] }}</td>
<td class="{{ f['risk'] }}">{{ f['risk'] }}</td></tr>
{% endfor %}</table>
{% else %}<p>None</p>{% endif %}

<h3>Unchanged: {{ same }}</h3>
"""

def common():
    return dict(name=PROJECT_NAME, tagline=TAGLINE)

@app.route("/")
def home():
    return render_template_string(HOME, scans=get_scans(), **common())

@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    findings = get_findings(scan_id)
    counts = Counter(f["risk"] for f in findings)
    score, grade = calculate_score([f["risk"] for f in findings])
    chart_data = {"labels": LEVELS, "values": [counts.get(l, 0) for l in LEVELS]}
    advice = {f["port"]: get_advice(f["port"]) for f in findings}
    return render_template_string(DETAIL, scan_id=scan_id, findings=findings,
                                  counts=counts, score=score, grade=grade,
                                  chart_data=chart_data, advice=advice,
                                  levels=LEVELS, **common())

@app.route("/compare")
def compare():
    a = request.args.get("a", type=int)
    b = request.args.get("b", type=int)
    if not a or not b:
        return redirect("/")
    old = {(f["ip"], f["port"]): f for f in get_findings(a)}
    new = {(f["ip"], f["port"]): f for f in get_findings(b)}
    opened = [new[k] for k in new if k not in old]
    closed = [old[k] for k in old if k not in new]
    same = len([k for k in new if k in old])
    return render_template_string(COMPARE, a=a, b=b, opened=opened,
                                  closed=closed, same=same, **common())

def safe_cell(value):
    # Stops spreadsheet formula injection (cells starting with = + - @)
    text = str(value)
    return "'" + text if text and text[0] in "=+-@" else text

@app.route("/scan/<int:scan_id>/csv")
def export_csv(scan_id):
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["Host", "Port", "Service", "Banner", "Risk", "Notes", "Fix Advice"])
    for f in get_findings(scan_id):
        writer.writerow([safe_cell(x) for x in (f["ip"], f["port"], f["service"],
                         f["banner"], f["risk"], f["note"], get_advice(f["port"]))])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=scan_{scan_id}.csv"})

@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete_one(scan_id):
    delete_scan(scan_id)
    return redirect("/")

@app.route("/delete_selected", methods=["POST"])
def delete_selected():
    ids = request.form.getlist("ids", type=int)
    delete_scans(ids)
    return redirect("/")

@app.route("/delete_all", methods=["POST"])

def delete_everything():
    delete_all_scans()
    return redirect("/")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=7050, debug=True)
    
 