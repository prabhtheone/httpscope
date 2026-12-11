from datetime import datetime, timedelta, timezone
import re

WEAK_CIPHER_HINTS = ("NULL", "EXPORT", "RC4", "3DES", "DES_", "MD5")

TLS_VERSION_NAMES = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1", "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
    "769": "TLS 1.0", "770": "TLS 1.1",
    "771": "TLS 1.2", "772": "TLS 1.3",
}


def version_name(value):
    value = str(value).strip().lower()
    return TLS_VERSION_NAMES.get(value, value)


def _is_grease(value):
    try:
        n = int(str(value).strip(), 16)
        return 0 <= n <= 65535 and n >> 8 == (n & 255) and (n & 15) == 10
    except (ValueError, TypeError):
        return False


def _date(value):
    if not value:
        return None
    try:
        value = re.sub(r"(\.\d{6})\d+", r"\1", str(value).strip())
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, TypeError):
        return None


def _certificates(data):
    certs = list(data.get("certificates") or [])
    if not certs:
        for event in data.get("tls_events", []):
            certs.extend(event.get("certificates") or [])
    unique = {}
    for cert in certs:
        unique[(cert.get("frame_number"), cert.get("serial_number"), cert.get("subject"))] = cert
    return list(unique.values())


def assess(data, now=None):
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    now = now.astimezone(timezone.utc)

    findings = []

    def add(rule, severity, title, evidence, recommendation, confidence="Observed"):
        findings.append({
            "id": rule, "severity": severity, "title": title,
            "evidence": evidence, "recommendation": recommendation,
            "confidence": confidence, "source": "Passive packet evidence",
        })

    tls_events = data.get("tls_events", [])
    flows = data.get("flows", [])
    summary = data.get("summary", {})

    negotiated, advertised, record, legacy = set(), set(), set(), set()
    ciphers, snis, alpns, groups, key_shares, sigalgs = set(), set(), set(), set(), set(), set()
    negotiated_seen = False

    for event in tls_events:
        selected = event.get("negotiated_versions", event.get("versions", []))
        negotiated_seen |= bool(selected)
        negotiated.update(version_name(x) for x in selected if not _is_grease(x))
        advertised.update(version_name(x) for x in event.get("supported_versions", []) if not _is_grease(x))
        record.update(version_name(x) for x in event.get("record_versions", []) if not _is_grease(x))
        legacy.update(version_name(x) for x in event.get("legacy_handshake_versions", []) if not _is_grease(x))
        ciphers.update(event.get("ciphers", []))
        alpns.update(event.get("alpn", []))
        groups.update(x for x in event.get("groups", []) if not _is_grease(x))
        key_shares.update(x for x in event.get("key_share_groups", []) if not _is_grease(x))
        sigalgs.update(event.get("signature_algorithms", []))
        if event.get("sni"):
            snis.add(event["sni"])

    old = sorted(negotiated & {"SSL 3.0", "TLS 1.0", "TLS 1.1"})
    if old:
        add("TLS-001", "High", "Deprecated TLS protocol negotiated",
            ", ".join(old), "Disable obsolete SSL/TLS versions and prefer TLS 1.2 or TLS 1.3.")

    weak = sorted(x for x in ciphers if any(h in x.upper() for h in WEAK_CIPHER_HINTS))
    if weak:
        add("TLS-002", "High", "Potentially weak cipher suite observed",
            ", ".join(weak), "Review server cipher configuration and disable weak or obsolete suites.")

    if negotiated_seen and negotiated and not (negotiated & {"TLS 1.2", "TLS 1.3"}):
        add("TLS-003", "Medium", "No modern TLS version negotiated",
            ", ".join(sorted(negotiated)), "Configure endpoints to negotiate TLS 1.2 or TLS 1.3.")

    if not tls_events:
        add("TLS-004", "Info", "No TLS handshake metadata identified",
            "No TLS-related fields were extracted.", "Capture the beginning of new HTTPS connections.")

    if not snis:
        add("TLS-005", "Info", "SNI not observable",
            "No Server Name Indication value was extracted.",
            "SNI may be absent, encrypted using ECH, or missed because capture began after connection setup.")

    certs = _certificates(data)
    if not certs:
        add("PKI-001", "Info", "Certificate details unavailable in passive capture",
            "No decoded certificate object was extracted.",
            "TLS 1.3 commonly encrypts certificate messages; missing data does not establish invalidity.")

    expiry_window = now + timedelta(days=30)
    for cert in certs:
        subject = cert.get("subject") or "Unknown subject"
        start, end = _date(cert.get("not_before")), _date(cert.get("not_after"))

        if start is None or end is None:
            add("PKI-004", "Info", "Certificate validity information incomplete",
                f"{subject}: validity dates missing or unparseable.",
                "Obtain complete certificate validity fields before drawing conclusions.")
        elif start > end:
            add("PKI-004", "Info", "Certificate validity dates inconsistent",
                f"{subject}: not_before is later than not_after.",
                "Inspect the decoded certificate validity fields.")
        else:
            if now < start:
                add("PKI-003", "High", "Certificate is not yet valid",
                    f"{subject}: validity begins {start.isoformat()}.",
                    "Verify system clock and certificate issuance dates.")
            elif now > end:
                add("PKI-002", "High", "Certificate has expired",
                    f"{subject}: expired {end.isoformat()}.",
                    "Renew and deploy a currently valid certificate.")
            elif end <= expiry_window:
                add("PKI-005", "Low", "Certificate nearing expiry",
                    f"{subject}: expires {end.isoformat()}.",
                    "Plan certificate renewal before expiry.")

        signature = str(cert.get("signature_algorithm") or "").lower()
        if "md5" in signature:
            add("PKI-006", "High", "Weak certificate signature algorithm",
                f"{subject}: {signature}.", "Replace certificates using MD5 signatures.")
        elif "sha1" in signature:
            add("PKI-006", "Medium", "Deprecated certificate signature algorithm",
                f"{subject}: {signature}.", "Replace certificates using SHA-1 signatures.")

    chain_groups = {}
    for cert in certs:
        chain_groups.setdefault(cert.get("frame_number"), []).append(cert)

    chains = []
    for frame, chain in chain_groups.items():
        links = sum(
            bool(a.get("issuer") and b.get("subject") and a["issuer"].strip() == b["subject"].strip())
            for a, b in zip(chain, chain[1:])
        )
        chains.append({
            "frame_number": frame,
            "certificate_count": len(chain),
            "matched_links": links,
            "observed_order": [x.get("subject", "Unknown") for x in chain],
            "terminal_issuer": chain[-1].get("issuer", ""),
        })
        add("PKI-007", "Info", "Certificate chain relationships observed",
            f"Frame {frame}: {len(chain)} certificates; {links} adjacent issuer/subject matches.",
            "Name matching is not cryptographic chain or trust-store validation.")

    retrans = sum(int(f.get("tcp_retransmissions", 0) or 0) for f in flows)
    resets = sum(int(f.get("tcp_resets", 0) or 0) for f in flows)
    alerts = sum(int(f.get("tls_alert_count", 0) or 0) for f in flows)
    total_flow_packets = sum(int(f.get("packets", 0) or 0) for f in flows)

    if retrans >= 5 and total_flow_packets and retrans / total_flow_packets >= 0.03:
        add("NET-001", "Medium", "Elevated TCP retransmissions observed",
            f"{retrans} retransmissions across {total_flow_packets} flow packets.",
            "Investigate packet loss, congestion, wireless quality and path stability.")
    if resets >= 3:
        add("NET-002", "Medium", "Multiple TCP resets observed",
            f"{resets} TCP reset packets were observed.",
            "Review affected connections and endpoints; resets can be legitimate or indicate connection problems.")
    if alerts:
        add("TLS-006", "Low", "TLS alert messages observed",
            f"{alerts} flow-level TLS alert indicators were extracted.",
            "Inspect alert descriptions and handshake context; alerts can occur during normal connection closure.")

    if summary.get("packet_count", 0) == 0:
        add("CAP-001", "High", "Capture contains no packets",
            "TShark parsed zero packets.", "Verify the capture file, interface and capture duration.")

    weights = {"Critical": 40, "High": 25, "Medium": 15, "Low": 7, "Info": 0}
    risk = min(100, sum(weights.get(f["severity"], 0) for f in findings))
    posture = "High Risk" if risk >= 70 else "Elevated Risk" if risk >= 35 else "Needs Review" if risk else "No configured rule findings"

    return {
        "risk_score": risk,
        "posture": posture,
        "findings": findings,
        "observed": {
            "tls_versions": sorted(negotiated),
            "advertised_tls_versions": sorted(advertised),
            "record_layer_versions": sorted(record),
            "legacy_handshake_versions": sorted(legacy),
            "cipher_suites": sorted(ciphers),
            "sni_names": sorted(snis),
            "alpn_protocols": sorted(alpns),
            "supported_groups": sorted(groups),
            "key_share_groups": sorted(key_shares),
            "signature_algorithms": sorted(sigalgs),
            "certificate_fields_visible": bool(certs),
            "certificate_count": len(certs),
            "certificate_chains": chains,
            "tcp_retransmissions": retrans,
            "tcp_resets": resets,
            "tls_alert_flow_count": alerts,
        },
    }
