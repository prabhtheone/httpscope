from io import BytesIO
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm

def pdf_report(result):
    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=16*mm, leftMargin=16*mm)
    styles = getSampleStyleSheet()
    story = [Paragraph("HTTPScope Security Posture Assessment", styles["Title"]),
             Spacer(1, 8),
             Paragraph(f"Capture: {result.get('filename','Unknown')}", styles["Normal"]),
             Paragraph(f"Packets: {result['summary']['packet_count']} | Flows: {result['summary']['flow_count']} | TLS events: {result['summary']['tls_event_count']}", styles["Normal"]),
             Spacer(1, 10), Paragraph("Observed TLS metadata", styles["Heading2"])]
    obs = result["assessment"]["observed"]
    for label, values in obs.items():
        story.append(Paragraph(f"<b>{label.replace('_',' ').title()}:</b> {', '.join(map(str, values)) if isinstance(values, list) else values}", styles["BodyText"]))
    story += [Spacer(1, 10), Paragraph("Findings", styles["Heading2"])]
    rows = [["ID", "Severity", "Finding", "Evidence"]]
    for f in result["assessment"]["findings"]:
        rows.append([f["id"], f["severity"], f["title"], f["evidence"][:220]])
    table = Table(rows, repeatRows=1, colWidths=[18*mm, 20*mm, 55*mm, 75*mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), colors.HexColor("#172554")),
        ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("GRID", (0,0), (-1,-1), 0.3, colors.grey),
        ("VALIGN", (0,0), (-1,-1), "TOP"),
        ("FONTSIZE", (0,0), (-1,-1), 7),
        ("PADDING", (0,0), (-1,-1), 5),
    ]))
    story.append(table)
    story += [Spacer(1, 12), Paragraph("AI / behavioural analysis", styles["Heading2"]),
              Paragraph(result["ml"].get("note", result["ml"].get("message", "Not available")), styles["BodyText"])]
    doc.build(story)
    return buf.getvalue()
