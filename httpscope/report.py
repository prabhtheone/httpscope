from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
)


def safe(value):
    """Convert arbitrary values into safe PDF paragraph text."""
    if value is None:
        return "Not observed"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(str(item) for item in value) or "None"
    if isinstance(value, dict):
        return "; ".join(
            f"{key}: {value}" for key, value in value.items()
        )
    return str(value)


def paragraph(value, style):
    return Paragraph(escape(safe(value)), style)


def get_value(data, *keys):
    if not isinstance(data, dict):
        return None

    for key in keys:
        value = data.get(key)
        if value not in (None, ""):
            return value

    return None


def collect_certificates(tls_events):
    """Collect and deduplicate certificates attached to TLS events."""
    certificates = []
    seen = set()

    for event in tls_events or []:
        if not isinstance(event, dict):
            continue

        candidates = event.get("certificates") or []

        if isinstance(candidates, dict):
            candidates = [candidates]

        for cert in candidates:
            if not isinstance(cert, dict):
                continue

            identity = (
                get_value(cert, "serial_number", "serial", "serialNumber")
                or get_value(cert, "subject", "subject_name")
                or repr(cert)
            )

            if identity not in seen:
                seen.add(identity)
                certificates.append(cert)

    return certificates


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(
        16 * mm,
        10 * mm,
        "HTTPScope | Passive HTTPS Traffic Assessment",
    )
    canvas.drawRightString(
        A4[0] - 16 * mm,
        10 * mm,
        f"Page {doc.page}",
    )
    canvas.restoreState()


def pdf_report(result):
    buf = BytesIO()

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        rightMargin=16 * mm,
        leftMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=18 * mm,
        title="HTTPScope Security Posture Assessment",
        author="HTTPScope",
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="Section",
        parent=styles["Heading2"],
        textColor=colors.HexColor("#172554"),
        spaceBefore=12,
        spaceAfter=6,
    ))

    styles.add(ParagraphStyle(
        name="SmallBody",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        spaceAfter=4,
    ))

    styles.add(ParagraphStyle(
        name="Cell",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        wordWrap="CJK",
    ))

    styles.add(ParagraphStyle(
        name="CellHeader",
        parent=styles["BodyText"],
        fontSize=7,
        leading=9,
        textColor=colors.white,
        alignment=TA_CENTER,
    ))

    story = []

    summary = result.get("summary") or {}
    assessment = result.get("assessment") or {}
    observed = assessment.get("observed") or {}
    findings = assessment.get("findings") or []
    ml = result.get("ml") or {}
    tls_events = result.get("tls_events") or []

    # Title and capture information
    story.append(Paragraph(
        "HTTPScope Security Posture Assessment",
        styles["Title"],
    ))
    story.append(Paragraph(
        "AI-Assisted Security Posture Assessment of HTTPS Traffic",
        styles["Normal"],
    ))
    story.append(Spacer(1, 8))

    metadata = [
        ["Capture file", safe(result.get("filename", "Unknown"))],
        ["Packets", safe(summary.get("packet_count", 0))],
        ["Flows", safe(summary.get("flow_count", 0))],
        ["TLS events", safe(summary.get("tls_event_count", 0))],
        ["DNS queries", safe(summary.get("dns_query_count", 0))],
    ]

    meta_table = Table(
        [
            [
                paragraph(row[0], styles["Cell"]),
                paragraph(row[1], styles["Cell"]),
            ]
            for row in metadata
        ],
        colWidths=[40 * mm, 130 * mm],
    )

    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 6),
    ]))

    story.append(meta_table)

    # Risk overview
    story.append(Paragraph("Security Assessment Overview", styles["Section"]))

    risk_score = assessment.get("risk_score", "N/A")
    posture = assessment.get("posture", "Not available")

    risk_data = [
        [
            paragraph("Rule-based risk score", styles["CellHeader"]),
            paragraph("Observed posture", styles["CellHeader"]),
        ],
        [
            paragraph(f"{risk_score}/100", styles["Heading2"]),
            paragraph(posture, styles["BodyText"]),
        ],
    ]

    risk_table = Table(
        risk_data,
        colWidths=[45 * mm, 125 * mm],
    )

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#eff6ff")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("ALIGN", (0, 0), (0, -1), "CENTER"),
        ("PADDING", (0, 0), (-1, -1), 8),
    ]))

    story.append(risk_table)
    story.append(Spacer(1, 6))

    story.append(Paragraph(
        "The risk score represents configured rule-based findings. "
        "It is not a complete vulnerability scan or proof of compromise.",
        styles["SmallBody"],
    ))

    # Observed metadata
    story.append(Paragraph("Observed TLS / PKI Metadata", styles["Section"]))

    if observed:
        observation_rows = [
            [
                paragraph("Observation", styles["CellHeader"]),
                paragraph("Value", styles["CellHeader"]),
            ]
        ]

        for key, value in observed.items():
            observation_rows.append([
                paragraph(key.replace("_", " ").title(), styles["Cell"]),
                paragraph(value, styles["Cell"]),
            ])

        observation_table = Table(
            observation_rows,
            colWidths=[48 * mm, 122 * mm],
            repeatRows=1,
        )

        observation_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f8fafc")]),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))

        story.append(observation_table)
    else:
        story.append(Paragraph(
            "No observation metadata was available.",
            styles["SmallBody"],
        ))

    # Certificate details
    certificates = collect_certificates(tls_events)

    story.append(Paragraph("Certificate Details", styles["Section"]))

    if certificates:
        cert_rows = [[
            paragraph("Field", styles["CellHeader"]),
            paragraph("Observed value", styles["CellHeader"]),
        ]]

        fields = [
            ("Subject", ("subject", "subject_name")),
            ("Issuer", ("issuer", "issuer_name")),
            ("Valid from", ("not_before", "notBefore", "valid_from")),
            ("Valid until", ("not_after", "notAfter", "valid_until")),
            ("Signature algorithm", (
                "signature_algorithm", "signature", "signatureAlgorithm"
            )),
            ("Public key algorithm", (
                "public_key_algorithm", "public_key", "key_algorithm"
            )),
            ("Serial number", ("serial_number", "serial", "serialNumber")),
        ]

        for index, cert in enumerate(certificates, start=1):
            cert_rows.append([
                paragraph(f"Certificate {index}", styles["Cell"]),
                paragraph(
                    get_value(cert, "subject", "subject_name") or
                    "Certificate details",
                    styles["Cell"],
                ),
            ])

            for label, keys in fields[1:]:
                value = get_value(cert, *keys)
                if value is not None:
                    cert_rows.append([
                        paragraph(label, styles["Cell"]),
                        paragraph(value, styles["Cell"]),
                    ])

        cert_table = Table(
            cert_rows,
            colWidths=[48 * mm, 122 * mm],
            repeatRows=1,
        )

        cert_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f8fafc")]),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))

        story.append(cert_table)
    else:
        story.append(Paragraph(
            "No certificate details were visible in the captured TLS traffic. "
            "This can occur when certificate messages are encrypted or absent "
            "from the capture.",
            styles["SmallBody"],
        ))

    # Findings and recommendations
    story.append(Paragraph("Security Findings and Recommendations", styles["Section"]))

    if findings:
        finding_rows = [[
            paragraph("ID", styles["CellHeader"]),
            paragraph("Severity", styles["CellHeader"]),
            paragraph("Finding and evidence", styles["CellHeader"]),
            paragraph("Recommendation", styles["CellHeader"]),
        ]]

        for finding in findings:
            finding_text = (
                f"<b>{escape(safe(finding.get('title', 'Untitled finding')))}</b>"
                f"<br/><br/><b>Evidence:</b> "
                f"{escape(safe(finding.get('evidence', 'Not provided')))}"
                f"<br/><br/><b>Confidence:</b> "
                f"{escape(safe(finding.get('confidence', 'Not provided')))}"
                f"<br/><b>Source:</b> "
                f"{escape(safe(finding.get('source', 'Not provided')))}"
            )

            finding_rows.append([
                paragraph(finding.get("id", "N/A"), styles["Cell"]),
                paragraph(finding.get("severity", "N/A"), styles["Cell"]),
                Paragraph(finding_text, styles["Cell"]),
                paragraph(
                    finding.get("recommendation", "No recommendation provided"),
                    styles["Cell"],
                ),
            ])

        findings_table = Table(
            finding_rows,
            colWidths=[15 * mm, 20 * mm, 72 * mm, 63 * mm],
            repeatRows=1,
        )

        findings_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172554")),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cbd5e1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, colors.HexColor("#f8fafc")]),
            ("PADDING", (0, 0), (-1, -1), 5),
        ]))

        story.append(findings_table)
    else:
        story.append(Paragraph(
            "No configured rule findings were triggered. "
            "This does not establish that the traffic or destination is secure.",
            styles["SmallBody"],
        ))

    # AI / behavioural analysis
    story.append(Paragraph("AI / Behavioural Analysis", styles["Section"]))

    ml_note = ml.get(
        "note",
        ml.get("message", "Machine-learning analysis was not available."),
    )

    story.append(paragraph(ml_note, styles["SmallBody"]))

    if ml.get("status") == "complete":
        story.append(Paragraph(
            f"Flagged anomalous flows: {safe(ml.get('anomaly_count', 0))}",
            styles["SmallBody"],
        ))

    # Limitations
    story.append(Paragraph("Assessment Scope and Limitations", styles["Section"]))

    limitations = [
        "HTTPScope performs passive analysis of captured network traffic.",
        "Application payloads are not decrypted or inspected.",
        "Only metadata visible in the supplied capture can be assessed.",
        "Missing TLS or certificate fields mean not observed, not automatically insecure.",
        "Certificate issuer/subject relationships do not independently prove "
        "certificate trust-chain validity.",
        "An anomaly or rule finding is an indicator for investigation, not proof "
        "of an attack.",
        "The risk score reflects configured assessment rules and should not be "
        "treated as a complete security rating.",
    ]

    for item in limitations:
        story.append(Paragraph(
            f"• {escape(item)}",
            styles["SmallBody"],
        ))

    doc.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer,
    )

    return buf.getvalue()
