
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from httpscope.tshark import run


def _walk(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, value
            yield from _walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _field_values(layers, field):
    results = []

    for key, value in _walk(layers):
        if key == field:
            values = value if isinstance(value, list) else [value]
            results.extend(
                str(item)
                for item in values
                if item not in (None, "")
            )

    return list(dict.fromkeys(results))


def _first_field(layers, field, default=""):
    values = _field_values(layers, field)
    return values[0] if values else default


def _timestamp(layers):
    value = _first_field(layers, "frame.time_epoch")

    if not value:
        return 0.0

    try:
        return float(value)
    except ValueError:
        try:
            value = value.replace("Z", "+00:00")

            # Python 3.9 compatibility: limit fractional seconds to 6 digits.
            if "." in value:
                prefix, remainder = value.split(".", 1)
                fraction = remainder[:remainder.find("+")] if "+" in remainder else remainder
                timezone_part = remainder[len(fraction):]
                value = prefix + "." + fraction[:6].ljust(6, "0") + timezone_part

            parsed = datetime.fromisoformat(value)
            return parsed.timestamp()

        except (ValueError, OverflowError):
            return 0.0

def _protocol(layers):
    # QUIC carries TLS internally, so classify QUIC first.
    if "quic" in layers:
        return "QUIC"

    if "tls" in layers:
        return "TLS"

    protocols = _first_field(layers, "frame.protocols").lower().split(":")

    for candidate in ("http2", "http", "dns", "tcp", "udp"):
        if candidate in protocols:
            return candidate.upper()

    return "OTHER"


def _endpoint(layers, direction):
    for field in (f"ip.{direction}", f"ipv6.{direction}", f"eth.{direction}"):
        value = _first_field(layers, field)
        if value:
            return value
    return ""


def _port(layers, direction):
    for field in (f"tcp.{direction}port", f"udp.{direction}port"):
        value = _first_field(layers, field)
        if value:
            return value
    return ""


def _to_float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default



def _pdml_field(element, name):
    return next(
        (field for field in element.iter("field")
         if field.get("name") == name),
        None
    )


def _pdml_dn(element, name):
    field = _pdml_field(element, name)
    if field is None:
        return ""

    rdn = next(
        (item for item in field.iter("field")
         if item.get("name", "").endswith(".rdnSequence")),
        None
    )
    if rdn is None:
        return ""

    text = rdn.get("showname", "")
    if "(" in text and text.endswith(")"):
        return text.split("(", 1)[1][:-1]
    return text


def _pdml_time(element, name):
    field = _pdml_field(element, name)
    if field is None:
        return ""

    value = _pdml_field(field, "x509af.utcTime")
    return value.get("show", "") if value is not None else ""


def _parse_certificate_pdml(path):
    result = run([
        "-r", str(path),
        "-Y", "tls.handshake.type == 11",
        "-T", "pdml"
    ], timeout=300)

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "TShark certificate PDML extraction failed."
        )

    try:
        root = ET.fromstring(result.stdout or "<pdml/>")
    except ET.ParseError as exc:
        raise RuntimeError("TShark returned invalid certificate PDML.") from exc

    certificates = []

    for packet in root.findall("packet"):
        frame = _pdml_field(packet, "frame.number")
        frame_number = frame.get("show", "") if frame is not None else ""

        for cert in packet.iter("field"):
            if cert.get("name") != "tls.handshake.certificate":
                continue

            signed = _pdml_field(cert, "x509af.signedCertificate_element")
            if signed is None:
                continue

            serial = _pdml_field(signed, "x509af.serialNumber")
            signature = _pdml_field(signed, "x509af.signature_element")
            version = _pdml_field(signed, "x509af.version")

            algorithm = None
            public_key = _pdml_field(
                signed, "x509af.subjectPublicKeyInfo_element"
            )
            if public_key is not None:
                algorithm = _pdml_field(
                    public_key, "x509af.algorithm.id"
                )

            signature_name = ""
            if signature is not None:
                signature_name = signature.get("showname", "")
                if "(" in signature_name and signature_name.endswith(")"):
                    signature_name = signature_name.split("(", 1)[1][:-1]

            certificates.append({
                "frame_number": frame_number,
                "version": version.get("showname", "") if version is not None else "",
                "serial_number": serial.get("showname", "").split(": ", 1)[-1] if serial is not None else "",
                "subject": _pdml_dn(signed, "x509af.subject"),
                "issuer": _pdml_dn(signed, "x509af.issuer"),
                "not_before": _pdml_time(signed, "x509af.notBefore"),
                "not_after": _pdml_time(signed, "x509af.notAfter"),
                "signature_algorithm": signature_name,
                "public_key_algorithm": algorithm.get("showname", "").split(": ", 1)[-1] if algorithm is not None else "",
            })

    return certificates




def _is_grease_version(value):
    try:
        number = int(str(value), 16)
        byte = number & 0xff
        return (number >> 8) == byte and (byte & 0x0f) == 0x0a
    except (TypeError, ValueError):
        return False


def _extract_tls_field_data(path):
    result = run([
        "-r", str(path),
        "-Y", "tls.handshake.type",
        "-T", "fields",
        "-E", "header=n",
        "-E", "separator=|",
        "-E", "occurrence=a",
        "-e", "frame.number",
        "-e", "tls.handshake.type",
        "-e", "tls.handshake.extensions_server_name",
        "-e", "tls.handshake.extensions.supported_version",
        "-e", "tls.handshake.version",
        "-e", "tls.record.version",
    ], timeout=300)

    by_frame = {}

    def values(value):
        return [
            item.strip()
            for item in value.split(",")
            if item.strip()
        ]

    for line in result.stdout.splitlines():
        parts = line.strip().split("|")
        if len(parts) < 6:
            continue

        frame, types, sni, supported, handshake, record = parts[:6]

        if not frame:
            continue

        item = by_frame.setdefault(frame, {
            "sni": "",
            "record_versions": [],
            "legacy_handshake_versions": [],
            "supported_versions": [],
            "negotiated_versions": [],
        })

        handshake_types = values(types)
        supported_values = values(supported)
        handshake_values = values(handshake)
        record_values = values(record)

        if "1" in handshake_types and sni:
            item["sni"] = sni

        item["record_versions"].extend(record_values)

        if handshake_values:
            item["legacy_handshake_versions"].extend(handshake_values)

        item["supported_versions"].extend(supported_values)

        # Only ServerHello identifies the selected protocol version.
        if "2" in handshake_types:
            selected = [
                version for version in supported_values
                if not _is_grease_version(version)
            ]

            if not selected:
                selected = handshake_values

            item["negotiated_versions"].extend(selected)

    for item in by_frame.values():
        for key in (
            "record_versions",
            "legacy_handshake_versions",
            "supported_versions",
            "negotiated_versions",
        ):
            item[key] = list(dict.fromkeys(item[key]))

    return by_frame



def parse_capture(path):
    tls_field_data_by_frame = _extract_tls_field_data(path)
    path = Path(path)

    if not path.exists() or path.stat().st_size == 0:
        raise ValueError("Capture file is missing or empty.")

    result = run(["-r", str(path), "-T", "json"], timeout=300)

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "TShark could not parse this capture."
        )

    try:
        packets = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError("TShark returned invalid JSON.") from exc

    certificates = _parse_certificate_pdml(path)
    certificates_by_frame = {}
    for certificate in certificates:
        certificates_by_frame.setdefault(
            certificate["frame_number"], []
        ).append(certificate)

    rows = []
    dns_queries = []
    tls_events = []

    for packet in packets:
        layers = packet.get("_source", {}).get("layers", {})

        timestamp = _timestamp(layers)
        length = int(_to_float(_first_field(layers, "frame.len")))

        src = _endpoint(layers, "src")
        dst = _endpoint(layers, "dst")
        sport = _port(layers, "src")
        dport = _port(layers, "dst")

        protocol = _protocol(layers)

        endpoint_a = f"{src}:{sport}" if src else ""
        endpoint_b = f"{dst}:{dport}" if dst else ""
        flow_key = tuple(sorted((endpoint_a, endpoint_b)))

        flow = " ↔ ".join(flow_key) if any(flow_key) else "Unknown flow"

        frame_number = _first_field(layers, "frame.number")
        tls_field_data = tls_field_data_by_frame.get(frame_number, {})

        sni = (
            tls_field_data.get("sni")
            or _first_field(layers, "tls.handshake.extensions_server_name")
        )

        record_versions = tls_field_data.get("record_versions", [])
        legacy_handshake_versions = tls_field_data.get(
            "legacy_handshake_versions", []
        )
        supported_versions = tls_field_data.get("supported_versions", [])
        negotiated_versions = tls_field_data.get("negotiated_versions", [])

        # Keep the existing versions field for compatibility, but make it
        # contain negotiated versions only.
        tls_versions = negotiated_versions

        ciphers = _field_values(layers, "tls.handshake.ciphersuite")
        alpn = _field_values(layers, "tls.handshake.extensions_alpn_str")

        groups = _field_values(
            layers, "tls.handshake.extensions_supported_group"
        )

        sigalgs = _field_values(
            layers, "tls.handshake.sig_hash_alg"
        )

        handshake_types = _field_values(
            layers, "tls.handshake.type"
        )

        cert_metadata = {
            "subject": _field_values(layers, "x509af.subject"),
            "issuer": _field_values(layers, "x509af.issuer"),
            "not_before": _field_values(layers, "x509af.notBefore"),
            "not_after": _field_values(layers, "x509af.notAfter"),
            "serial_number": _field_values(layers, "x509af.serialNumber"),
        }
        cert_metadata = {
            key: value for key, value in cert_metadata.items() if value
        }

        dns = _field_values(layers, "dns.qry.name")
        dns_queries.extend(dns)

        has_tls_data = (
            protocol == "TLS" or any(
                key.startswith("tls") for key in layers
            )
        )

        if has_tls_data:
            frame_number = _first_field(layers, "frame.number")
            tls_events.append({
                "timestamp": timestamp,
                "frame_number": frame_number,
                "certificates": certificates_by_frame.get(frame_number, []),
                "src": src,
                "dst": dst,
                "sni": sni,
                "versions": tls_versions,
                "negotiated_versions": negotiated_versions,
                "record_versions": record_versions,
                "legacy_handshake_versions": legacy_handshake_versions,
                "supported_versions": supported_versions,
                "ciphers": ciphers,
                "alpn": alpn,
                "groups": groups,
                "signature_algorithms": sigalgs,
                "handshake_types": handshake_types,
                "certificate_metadata": cert_metadata,
            })

        rows.append({
            "timestamp": timestamp,
            "length": length,
            "src": src,
            "dst": dst,
            "srcport": sport,
            "dstport": dport,
            "protocol": protocol,
            "flow": flow,
            "sni": sni,
            "tls_versions": ", ".join(tls_versions),
            "ciphers": ", ".join(ciphers),
            "alpn": ", ".join(alpn),
            "dns": ", ".join(dns),
        })

    flows = {}

    for row in rows:
        key = row["flow"]

        flow = flows.setdefault(key, {
            "flow": key,
            "packets": 0,
            "bytes": 0,
            "first_seen": row["timestamp"],
            "last_seen": row["timestamp"],
            "tls_packets": 0,
            "dns_packets": 0,
            "sni": set(),
            "versions": set(),
            "ciphers": set(),
        })

        flow["packets"] += 1
        flow["bytes"] += row["length"]

        if row["timestamp"] > 0:
            if flow["first_seen"] <= 0:
                flow["first_seen"] = row["timestamp"]
            else:
                flow["first_seen"] = min(
                    flow["first_seen"], row["timestamp"]
                )

            flow["last_seen"] = max(
                flow["last_seen"], row["timestamp"]
            )

        if row["protocol"] == "TLS":
            flow["tls_packets"] += 1

        if row["protocol"] == "DNS":
            flow["dns_packets"] += 1

        if row["sni"]:
            flow["sni"].add(row["sni"])

        flow["versions"].update(
            x for x in row["tls_versions"].split(", ") if x
        )
        flow["ciphers"].update(
            x for x in row["ciphers"].split(", ") if x
        )

    flow_rows = []

    for flow in flows.values():
        duration = max(
            0.0,
            flow["last_seen"] - flow["first_seen"]
        )

        packets = flow["packets"]
        byte_count = flow["bytes"]

        flow_rows.append({
            "flow": flow["flow"],
            "packets": packets,
            "bytes": byte_count,
            "duration_seconds": round(duration, 6),
            "avg_packet_size": round(byte_count / packets, 2) if packets else 0,
            "packets_per_second": round(packets / duration, 4) if duration > 0 else 0,
            "bytes_per_second": round(byte_count / duration, 4) if duration > 0 else 0,
            "tls_packets": flow["tls_packets"],
            "dns_packets": flow["dns_packets"],
            "sni": ", ".join(sorted(flow["sni"])),
            "versions": ", ".join(sorted(flow["versions"])),
            "ciphers": ", ".join(sorted(flow["ciphers"])),
        })

    return {
        "rows": rows,
        "packets": rows,
        "flows": flow_rows,
        "tls_events": tls_events,
        "certificates": certificates,
        "dns_queries": list(dict.fromkeys(dns_queries)),
        "summary": {
            "packet_count": len(rows),
            "flow_count": len(flow_rows),
            "tls_event_count": len(tls_events),
            "certificate_count": len(certificates),
            "dns_query_count": len(dns_queries),
            "total_bytes": sum(row["length"] for row in rows),
        },
    }
