from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (SimpleDocTemplate, Paragraph,
                                Spacer, Table, TableStyle)

from risk import calculate_score, get_advice

RISK_COLORS = {"Low": "#2e7d32", "Medium": "#f9a825",
               "High": "#ef6c00", "Critical": "#c62828"}


def clean(text):
    # Paragraph reads <tags>, so escape banner text and remove line breaks
    return escape(str(text)).replace("\n", " ").replace("\r", " ")


def save_pdf(results, filename="report.pdf", project_name="SECURESCAN FRAMEWORK"):
    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=8, leading=10)

    score, grade = calculate_score([p["risk"] for h in results for p in h["ports"]])

    story = [
        Paragraph(f"{project_name}: Network Security Assessment Report", styles["Title"]),
        Paragraph(f"Generated: {datetime.now():%Y-%m-%d %H:%M}", styles["Normal"]),
        Spacer(1, 10),
        Paragraph(f"Overall Risk Score: <b>{score}/100 ({grade})</b>", styles["Heading2"]),
        Spacer(1, 10),
    ]

    data = [["Host", "Port", "Service", "Banner", "Risk", "Notes", "Fix Advice"]]
    for host in results:
        for p in host["ports"]:
            color = RISK_COLORS[p["risk"]]
            data.append([
                Paragraph(clean(host["ip"]), cell),
                Paragraph(str(p["port"]), cell),
                Paragraph(clean(p["service"]), cell),
                Paragraph(clean(p["banner"]), cell),
                Paragraph(f'<font color="{color}"><b>{p["risk"]}</b></font>', cell),
                Paragraph(clean(p["note"]), cell),
                Paragraph(clean(get_advice(p["port"])), cell),
            ])

    table = Table(data, colWidths=[90, 40, 60, 150, 55, 150, 237], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#222222")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)

    doc = SimpleDocTemplate(filename, pagesize=landscape(A4),
                            leftMargin=30, rightMargin=30,
                            topMargin=30, bottomMargin=30)
    doc.build(story)