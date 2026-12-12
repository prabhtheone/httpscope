from datetime import datetime, timedelta, timezone
import re

WEAK_CIPHER_HINTS = ("NULL", "EXPORT", "RC4", "3DES", "DES_", "MD5")

# Known weak/obsolete TLS cipher-suite identifiers.
# TShark commonly returns hexadecimal IDs rather than descriptive names.
WEAK_CIPHER_IDS = {
    "0x0000", "0x0001", "0x0002", "0x0003", "0x0004",
    "0x0005", "0x0006", "0x0008", "0x0009", "0x000a",
    "0x000b", "0x0016", "0x0017", "0x0018",
}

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




def _normalize_dns_name(value):
    return str(value or "").strip().rstrip(".").lower()


def _hostname_matches(hostname, pattern):
    hostname = _normalize_dns_name(hostname)
    pattern = _normalize_dns_name(pattern)

    if not hostname or not pattern:
        return False

    if hostname == pattern:
        return True

    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix or not hostname.endswith("." + suffix):
            return False

        prefix = hostname[:-(len(suffix) + 1)]
        return bool(prefix) and "." not in prefix

    return False


def _hostname_assessments(data, certs):
    events_by_flow = {}

    for event in data.get("tls_events", []):
        flow = event.get("flow")
        sni = _normalize_dns_name(event.get("sni"))

        if flow and sni:
            events_by_flow.setdefault(flow, set()).add(sni)

    certs_by_flow = {}
    for cert in certs:
        flow = cert.get("flow")
        if flow:
            certs_by_flow.setdefault(flow, []).append(cert)

    results = []

    for flow, hostnames in sorted(events_by_flow.items()):
        flow_certs = certs_by_flow.get(flow, [])

        if not flow_certs:
            for hostname in sorted(hostnames):
                results.append({
                    "flow": flow,
                    "sni": hostname,
                    "certificate_subject": "",
                    "subject_alt_names": [],
                    "status": "not_observed",
                })
            continue

        flow_certs.sort(
            key=lambda cert: (
                int(cert.get("frame_number") or 0)
                if str(cert.get("frame_number") or "").isdigit()
                else 0,
                int(cert.get("certificate_index") or 0),
            )
        )

        leaf = flow_certs[0]
        sans = [
            _normalize_dns_name(name)
            for name in (leaf.get("subject_alt_names") or [])
            if _normalize_dns_name(name)
        ]

        for hostname in sorted(hostnames):
            if not sans:
                status = "not_observed"
            elif any(_hostname_matches(hostname, san) for san in sans):
                status = "match"
            else:
                status = "mismatch"

            results.append({
                "flow": flow,
                "sni": hostname,
                "certificate_subject": leaf.get("subject") or "",
                "subject_alt_names": sans,
                "status": status,
            })

    return results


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
    ciphers = set()
    offered_ciphers = set()
    selected_ciphers = set()
    snis, alpns, groups, key_shares, sigalgs = set(), set(), set(), set(), set()
    negotiated_seen = False

    for event in tls_events:
        selected = event.get("negotiated_versions", event.get("versions", []))
        negotiated_seen |= bool(selected)
        negotiated.update(version_name(x) for x in selected if not _is_grease(x))
        advertised.update(version_name(x) for x in event.get("supported_versions", []) if not _is_grease(x))
        record.update(version_name(x) for x in event.get("record_versions", []) if not _is_grease(x))
        legacy.update(version_name(x) for x in event.get("legacy_handshake_versions", []) if not _is_grease(x))
        ciphers.update(
            x for x in event.get("ciphers", []) if not _is_grease(x)
        )

        # New parser output provides explicit fields. The fallback supports
        # older saved assessment data without misclassifying ClientHello offers.
        offered = event.get("offered_ciphers")
        selected_suites = event.get("selected_ciphers")

        if offered is not None:
            offered_ciphers.update(x for x in offered if not _is_grease(x))
        elif "1" in event.get("handshake_types", []):
            offered_ciphers.update(
                x for x in event.get("ciphers", []) if not _is_grease(x)
            )

        if selected_suites is not None:
            selected_ciphers.update(
                x for x in selected_suites if not _is_grease(x)
            )
        elif "2" in event.get("handshake_types", []):
            selected_ciphers.update(
                x for x in event.get("ciphers", []) if not _is_grease(x)
            )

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

    weak = sorted(
        x for x in selected_ciphers
        if x.lower() in WEAK_CIPHER_IDS
        or any(h in x.upper() for h in WEAK_CIPHER_HINTS)
    )
    if weak:
        add(
            "TLS-002", "High",
            "Potentially weak cipher suite negotiated",
            ", ".join(weak),
            "Review the negotiated cipher suite and disable weak or obsolete suites."
        )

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
    hostname_assessments = _hostname_assessments(data, certs)
    hostname_mismatches = [item for item in hostname_assessments if item["status"] == "mismatch"]
    for item in hostname_mismatches:
        add(
            "PKI-008", "Medium", "SNI does not match certificate SAN",
            f"Flow {item['flow']}: SNI {item['sni']} is not present in the observed leaf certificate SANs.",
            "Review the endpoint certificate deployment and hostname configuration. This passive comparison does not validate certificate trust."
        )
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
        frame = str(cert.get("frame_number") or "unknown")
        chain_groups.setdefault(frame, []).append(cert)

    chains = []

    for frame, group in chain_groups.items():
        # Remove duplicate certificate records within this frame.
        unique = {}
        for cert in group:
            key = (
                cert.get("serial_number"),
                cert.get("subject"),
                cert.get("issuer"),
            )
            unique[key] = cert

        group = list(unique.values())

        subjects = [
            str(cert.get("subject") or "").strip()
            for cert in group
        ]
        issuers = [
            str(cert.get("issuer") or "").strip()
            for cert in group
        ]

        links = []
        unmatched_issuers = []

        for index, cert in enumerate(group):
            issuer = issuers[index]
            if not issuer:
                continue

            matches = [
                j for j, subject in enumerate(subjects)
                if subject and subject == issuer
            ]

            if len(matches) == 1:
                links.append({
                    "subject": subjects[index],
                    "issuer_subject": subjects[matches[0]],
                })
            elif len(matches) == 0 and issuer != subjects[index]:
                unmatched_issuers.append(issuer)

        # Identify likely leaf candidates: subjects not referenced
        # as another certificate's issuer.
        referenced_subjects = {
            link["issuer_subject"] for link in links
        }
        starts = [
            i for i, subject in enumerate(subjects)
            if subject and subject not in referenced_subjects
        ]

        observed_order = []
        ambiguous = False
        visited = set()

        if len(starts) == 1:
            current = starts[0]

            while current not in visited:
                visited.add(current)
                observed_order.append(subjects[current])

                candidates = [
                    j for j, subject in enumerate(subjects)
                    if j != current
                    and subject
                    and subject == issuers[current]
                ]

                if len(candidates) > 1:
                    ambiguous = True
                    break

                if len(candidates) == 0:
                    break

                current = candidates[0]

        elif len(starts) > 1:
            ambiguous = True

        terminal_issuer = ""
        if observed_order:
            last_subject = observed_order[-1]
            last_indices = [
                i for i, subject in enumerate(subjects)
                if subject == last_subject
            ]
            if last_indices:
                terminal_issuer = issuers[last_indices[0]]

        if ambiguous:
            status = "ambiguous"
        elif len(visited) < len(group) and observed_order:
            status = "partial_or_disconnected"
        elif terminal_issuer and terminal_issuer in subjects:
            status = "name_linked_terminal"
        elif terminal_issuer:
            status = "partial_observed"
        else:
            status = "incomplete_metadata"

        chain = {
            "frame_number": frame,
            "certificate_count": len(group),
            "matched_links": len(links),
            "links": links,
            "observed_order": observed_order,
            "terminal_issuer": terminal_issuer,
            "unmatched_issuers": sorted(set(unmatched_issuers)),
            "status": status,
            "trust_validated": False,
        }
        chains.append(chain)

        add(
            "PKI-007",
            "Info",
            "Certificate chain relationships observed",
            (
                f"Frame {frame}: {len(group)} certificates, "
                f"{len(links)} issuer/subject matches; "
                f"status: {status}; "
                f"unmatched issuers: "
                f"{len(chain['unmatched_issuers'])}."
            ),
            "Relationships are based on decoded names only. "
            "Cryptographic signatures and trust-store validation "
            "were not performed."
        )

    retrans = sum(int(f.get("tcp_retransmissions", 0) or 0) for f in flows)
    resets = sum(int(f.get("tcp_resets", 0) or 0) for f in flows)
    # This is a packet count, not a count of unique flows or alert messages.
    alerts = int(
        summary.get(
            "tls_alert_packets",
            sum(int(f.get("tls_alert_count", 0) or 0) for f in flows)
        ) or 0
    )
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
            f"{alerts} packet(s) containing TLS alert metadata were observed.",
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
            "offered_cipher_suites": sorted(offered_ciphers),
            "negotiated_cipher_suites": sorted(selected_ciphers),
            "sni_names": sorted(snis),
            "hostname_assessments": hostname_assessments,
            "alpn_protocols": sorted(alpns),
            "supported_groups": sorted(groups),
            "key_share_groups": sorted(key_shares),
            "signature_algorithms": sorted(sigalgs),
            "certificate_fields_visible": bool(certs),
            "certificate_count": len(certs),
            "certificate_chains": chains,
            "tcp_retransmissions": retrans,
            "tcp_resets": resets,
            "tls_alert_packet_count": alerts,
        },
    }
