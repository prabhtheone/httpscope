from datetime import datetime, timedelta, timezone
import re


WEAK_CIPHER_HINTS = (
    "NULL", "EXPORT", "RC4", "3DES", "DES_", "MD5",
)

TLS_VERSION_NAMES = {
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
    "769": "TLS 1.0",
    "770": "TLS 1.1",
    "771": "TLS 1.2",
    "772": "TLS 1.3",
}


def version_name(value):
    value = str(value).strip().lower()
    return TLS_VERSION_NAMES.get(value, value)


def _is_grease(value):
    value = str(value).strip().lower()
    try:
        number = int(value, 16) if value.startswith("0x") else int(value)
    except ValueError:
        return False

    return (
        0 <= number <= 0xFFFF
        and (number >> 8) == (number & 0xFF)
        and (number & 0x0F) == 0x0A
    )


def _parse_certificate_date(value):
    if not value:
        return None

    try:
        value = str(value).strip()
        value = re.sub(r"(\.\d{6})\d+", r"\1", value)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))

        if parsed.tzinfo is None:
            return None

        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def _get_certificates(data):
    certificates = list(data.get("certificates") or [])

    if not certificates:
        for event in data.get("tls_events", []):
            certificates.extend(event.get("certificates") or [])

    unique = {}

    for cert in certificates:
        key = (
            cert.get("frame_number"),
            cert.get("serial_number"),
            cert.get("subject"),
        )
        unique[key] = cert

    return list(unique.values())


def _certificate_chain_observations(certificates):
    groups = {}

    for cert in certificates:
        groups.setdefault(cert.get("frame_number"), []).append(cert)

    observations = []

    for frame, chain in groups.items():
        links = 0

        for current, following in zip(chain, chain[1:]):
            issuer = current.get("issuer", "").strip()
            next_subject = following.get("subject", "").strip()

            if issuer and next_subject and issuer == next_subject:
                links += 1

        observations.append({
            "frame_number": frame,
            "certificate_count": len(chain),
            "matched_links": links,
            "observed_order": [
                cert.get("subject", "Unknown subject")
                for cert in chain
            ],
            "terminal_issuer": chain[-1].get("issuer", "") if chain else "",
        })

    return observations


def assess(data, now=None):
    findings = []

    if now is None:
        now = datetime.now(timezone.utc)
    elif now.tzinfo is None:
        raise ValueError("now must be timezone-aware")

    now = now.astimezone(timezone.utc)

    def add(rule, severity, title, evidence, recommendation,
            confidence="Observed"):
        findings.append({
            "id": rule,
            "severity": severity,
            "title": title,
            "evidence": evidence,
            "recommendation": recommendation,
            "confidence": confidence,
            "source": "Passive packet evidence",
        })

    tls_events = data.get("tls_events", [])
    summary = data.get("summary", {})

    versions = set()
    advertised_versions = set()
    record_versions = set()
    legacy_handshake_versions = set()
    ciphers = set()
    snis = set()
    negotiated_version_observed = False

    for event in tls_events:
        # New parser output: only ServerHello-negotiated versions.
        if "negotiated_versions" in event:
            event_negotiated = event.get("negotiated_versions") or []
            negotiated_version_observed = (
                negotiated_version_observed or bool(event_negotiated)
            )
        else:
            # Backward compatibility for older parser output and tests.
            event_negotiated = event.get("versions", [])

        versions.update(
            version_name(v) for v in event_negotiated
            if not _is_grease(v)
        )

        advertised_versions.update(
            version_name(v) for v in event.get("supported_versions", [])
            if not _is_grease(v)
        )

        record_versions.update(
            version_name(v) for v in event.get("record_versions", [])
            if not _is_grease(v)
        )

        legacy_handshake_versions.update(
            version_name(v)
            for v in event.get("legacy_handshake_versions", [])
            if not _is_grease(v)
        )

        ciphers.update(event.get("ciphers", []))

        if event.get("sni"):
            snis.add(event["sni"])

    deprecated = {"SSL 3.0", "TLS 1.0", "TLS 1.1"}
    modern = {"TLS 1.2", "TLS 1.3"}

    old = sorted(versions & deprecated)

    if old:
        add(
            "TLS-001",
            "High",
            "Deprecated TLS protocol negotiated",
            ", ".join(old),
            "Disable obsolete SSL/TLS versions and prefer TLS 1.2 or TLS 1.3.",
        )

    weak = sorted(
        cipher for cipher in ciphers
        if any(hint in cipher.upper() for hint in WEAK_CIPHER_HINTS)
    )

    if weak:
        add(
            "TLS-002",
            "High",
            "Potentially weak cipher suite observed",
            ", ".join(weak),
            "Review server cipher configuration and disable weak or obsolete suites.",
        )

    if negotiated_version_observed and versions and not (versions & modern):
        add(
            "TLS-003",
            "Medium",
            "No modern TLS version negotiated",
            ", ".join(sorted(versions)),
            "Configure the endpoint to negotiate TLS 1.2 or TLS 1.3.",
        )

    if not tls_events:
        add(
            "TLS-004",
            "Info",
            "No TLS handshake metadata identified",
            "No TLS-related fields were extracted from this capture.",
            "Capture the beginning of new HTTPS connections; existing sessions may not include handshakes.",
        )

    if not snis:
        add(
            "TLS-005",
            "Info",
            "SNI not observable",
            "No Server Name Indication value was extracted.",
            "SNI may be absent, encrypted using ECH, or missed because capture began after connection setup.",
        )

    certificates = _get_certificates(data)

    if not certificates:
        add(
            "PKI-001",
            "Info",
            "Certificate details unavailable in passive capture",
            "No decoded certificate object was extracted. This does not establish that the certificate is invalid.",
            "Capture a visible certificate handshake or use endpoint-side certificate information. TLS 1.3 commonly encrypts certificate messages.",
        )

    expiry_window = now + timedelta(days=30)

    for cert in certificates:
        subject = cert.get("subject") or "Unknown subject"
        not_before = _parse_certificate_date(cert.get("not_before"))
        not_after = _parse_certificate_date(cert.get("not_after"))

        if not_before is None or not_after is None:
            missing = []

            if not_before is None:
                missing.append("not_before")
            if not_after is None:
                missing.append("not_after")

            add(
                "PKI-004",
                "Info",
                "Certificate validity information incomplete",
                f"{subject}: missing or unparseable {', '.join(missing)}.",
                "Obtain complete certificate validity fields before drawing conclusions about validity.",
            )
            continue

        if not_before > not_after:
            add(
                "PKI-004",
                "Info",
                "Certificate validity dates inconsistent",
                f"{subject}: not_before is later than not_after.",
                "Inspect the decoded certificate and verify its validity fields.",
            )
            continue

        if now < not_before:
            add(
                "PKI-003",
                "High",
                "Certificate is not yet valid",
                f"{subject}: validity begins {not_before.isoformat()}.",
                "Verify the system clock and certificate issuance dates.",
            )
        elif now > not_after:
            add(
                "PKI-002",
                "High",
                "Certificate has expired",
                f"{subject}: expired {not_after.isoformat()}.",
                "Renew and deploy a currently valid certificate.",
            )
        elif not_after <= expiry_window:
            add(
                "PKI-005",
                "Low",
                "Certificate nearing expiry",
                f"{subject}: expires {not_after.isoformat()}.",
                "Plan certificate renewal before its expiry date.",
            )

        signature = str(cert.get("signature_algorithm") or "").lower()

        if "md5" in signature:
            add(
                "PKI-006",
                "High",
                "Weak certificate signature algorithm",
                f"{subject}: {cert.get('signature_algorithm')}.",
                "Replace certificates using MD5 signatures with modern signature algorithms.",
            )
        elif "sha1" in signature:
            add(
                "PKI-006",
                "Medium",
                "Deprecated certificate signature algorithm",
                f"{subject}: {cert.get('signature_algorithm')}.",
                "Replace certificates using SHA-1 signatures with modern signature algorithms.",
            )

    chain_observations = _certificate_chain_observations(certificates)

    for chain in chain_observations:
        add(
            "PKI-007",
            "Info",
            "Certificate chain relationships observed",
            (
                f"Frame {chain['frame_number']}: "
                f"{chain['certificate_count']} certificates; "
                f"{chain['matched_links']} adjacent issuer/subject matches."
            ),
            "This is a decoded-name relationship check, not cryptographic chain or trust-store validation.",
        )

    if summary.get("packet_count", 0) == 0:
        add(
            "CAP-001",
            "High",
            "Capture contains no packets",
            "TShark parsed zero packets.",
            "Verify the capture file, interface, capture permissions and capture duration.",
        )

    weights = {
        "Critical": 40,
        "High": 25,
        "Medium": 15,
        "Low": 7,
        "Info": 0,
    }

    risk_score = min(
        100,
        sum(weights.get(finding["severity"], 0) for finding in findings),
    )

    if risk_score >= 70:
        posture = "High Risk"
    elif risk_score >= 35:
        posture = "Elevated Risk"
    elif risk_score > 0:
        posture = "Needs Review"
    else:
        posture = "No configured rule findings"

    return {
        "risk_score": risk_score,
        "posture": posture,
        "findings": findings,
        "observed": {
            "tls_versions": sorted(versions),
            "advertised_tls_versions": sorted(advertised_versions),
            "record_layer_versions": sorted(record_versions),
            "legacy_handshake_versions": sorted(legacy_handshake_versions),
            "cipher_suites": sorted(ciphers),
            "sni_names": sorted(snis),
            "certificate_fields_visible": bool(certificates),
            "certificate_count": len(certificates),
            "certificate_chains": chain_observations,
        },
    }
