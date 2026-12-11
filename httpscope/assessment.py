import re
from datetime import datetime, timezone

WEAK_CIPHER_HINTS = ("NULL", "EXPORT", "RC4", "3DES", "DES_", "MD5", "ANON", "ADH", "AECDH")
TLS_VERSION_NAMES = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0", "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2", "0x0304": "TLS 1.3",
    "769": "TLS 1.0", "770": "TLS 1.1", "771": "TLS 1.2", "772": "TLS 1.3",
}
def version_name(value):
    v = str(value).strip().lower()
    return TLS_VERSION_NAMES.get(v, v)

def assess(data):
    findings = []
    def add(rule, severity, title, evidence, recommendation, confidence="Observed"):
        findings.append({
            "id": rule, "severity": severity, "title": title,
            "evidence": evidence, "recommendation": recommendation,
            "confidence": confidence, "source": "Passive packet evidence",
        })

    versions, ciphers, snis = set(), set(), set()
    for event in data["tls_events"]:
        versions.update(version_name(v) for v in event["versions"])
        ciphers.update(event["ciphers"])
        if event["sni"]:
            snis.add(event["sni"])
    if any(v in versions for v in ("SSL 3.0", "TLS 1.0", "TLS 1.1")):
        old = sorted(v for v in versions if v in ("SSL 3.0", "TLS 1.0", "TLS 1.1"))
        add("TLS-001", "High", "Deprecated TLS protocol observed",
            ", ".join(old), "Disable obsolete SSL/TLS versions and prefer TLS 1.2 or TLS 1.3.")
    if any(any(h in c.upper() for h in WEAK_CIPHER_HINTS) for c in ciphers):
        weak = sorted(c for c in ciphers if any(h in c.upper() for h in WEAK_CIPHER_HINTS))
        add("TLS-002", "High", "Potentially weak cipher suite observed",
            ", ".join(weak), "Review server cipher configuration and disable weak or obsolete suites.")
    if versions and not any(v in versions for v in ("TLS 1.2", "TLS 1.3")):
        add("TLS-003", "Medium", "No modern TLS version identified",
            ", ".join(sorted(versions)), "Confirm modern TLS negotiation using a complete handshake capture.")
    if not data["tls_events"]:
        add("TLS-004", "Info", "No TLS handshake metadata identified",
            "No TLS-related fields were extracted from this capture.",
            "Capture the beginning of new HTTPS connections; existing sessions may not include handshakes.")
    if not snis:
        add("TLS-005", "Info", "SNI not observable",
            "No Server Name Indication value was extracted.",
            "SNI may be absent, encrypted using ECH, or missed because capture began after connection setup.")
    # Certificate metadata visibility: do not infer validity from opaque certificate bytes.
    cert_visible = any(e.get("certificate_metadata") for e in data["tls_events"])
    if not cert_visible:
        add("PKI-001", "Info", "Certificate details unavailable in passive capture",
            "No decoded certificate field was available.",
            "TLS 1.3 encrypts certificate messages after ServerHello; capture secrets or endpoint-side certificate data would be needed for deeper validation.")
    if data["summary"]["packet_count"] == 0:
        add("CAP-001", "High", "Capture contains no packets", "TShark parsed zero packets.",
            "Verify the capture file, interface, capture permissions and capture duration.")
    weights = {"Critical": 40, "High": 25, "Medium": 15, "Low": 7, "Info": 0}
    risk_score = min(100, sum(weights.get(f["severity"], 0) for f in findings))
    if risk_score >= 70:
        posture = "High Risk"
    elif risk_score >= 35:
        posture = "Elevated Risk"
    elif risk_score > 0:
        posture = "Needs Review"
    else:
        posture = "No configured rule findings"
    return {
        "risk_score": risk_score, "posture": posture,
        "findings": findings, "observed": {
            "tls_versions": sorted(versions), "cipher_suites": sorted(ciphers),
            "sni_names": sorted(snis), "certificate_fields_visible": cert_visible,
        }
    }
