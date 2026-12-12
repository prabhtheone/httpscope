
import json
import xml.etree.ElementTree as ET
from datetime import datetime
import re
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (
    rsa, ec, dsa, ed25519, ed448
)

from httpscope.tshark import run


def _walk(obj):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield key, value
            yield from _walk(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _walk(item)


def _values(layers, field):
    result = []
    for key, value in _walk(layers):
        if key == field:
            items = value if isinstance(value, list) else [value]
            result.extend(str(x) for x in items if x not in (None, ""))
    return list(dict.fromkeys(result))


def _first(layers, field, default=""):
    values = _values(layers, field)
    return values[0] if values else default


def _float(value, default=0.0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _timestamp(layers):
    for field in ("frame.time_epoch", "frame.time_utc", "frame.time"):
        value = _first(layers, field)
        if not value:
            continue

        try:
            return float(value)
        except (TypeError, ValueError):
            pass

        try:
            value = str(value).strip().replace("Z", "+00:00")

            # Python datetime supports microseconds; truncate extra precision.
            if "." in value:
                dot = value.index(".")
                timezone_start = max(
                    value.find("+", dot),
                    value.find("-", dot)
                )
                if timezone_start == -1:
                    timezone_start = len(value)

                fraction = value[dot + 1:timezone_start]
                value = (
                    value[:dot + 1]
                    + fraction[:6]
                    + value[timezone_start:]
                )

            return datetime.fromisoformat(value).timestamp()

        except (ValueError, TypeError, OverflowError):
            continue

    return 0.0


def _endpoint(layers, direction):
    for field in (
        f"ip.{direction}", f"ipv6.{direction}", f"eth.{direction}"
    ):
        value = _first(layers, field)
        if value:
            return value
    return ""


def _port(layers, direction):
    for field in (f"tcp.{direction}port", f"udp.{direction}port"):
        value = _first(layers, field)
        if value:
            return value
    return ""


def _transport(layers):
    protocols = _first(layers, "frame.protocols").lower().split(":")
    if "tcp" in protocols:
        return "TCP"
    if "udp" in protocols:
        return "UDP"
    return "OTHER"


def _protocol(layers):
    if "quic" in layers:
        return "QUIC"
    if "tls" in layers:
        return "TLS"
    protocols = _first(layers, "frame.protocols").lower().split(":")
    for candidate in ("http2", "http", "dns", "tcp", "udp"):
        if candidate in protocols:
            return candidate.upper()
    return "OTHER"


def _grease(value):
    try:
        number = int(str(value), 16)
        return (
            0 <= number <= 65535
            and number >> 8 == number & 255
            and number & 15 == 10
        )
    except (TypeError, ValueError):
        return False


def _pdml_field(element, name):
    return next(
        (x for x in element.iter("field") if x.get("name") == name),
        None,
    )


def _pdml_dn(element, name):
    field = _pdml_field(element, name)
    if field is None:
        return ""
    rdn = next(
        (x for x in field.iter("field")
         if x.get("name", "").endswith(".rdnSequence")),
        None,
    )
    if rdn is None:
        return ""
    text = rdn.get("showname", "")
    return text.split("(", 1)[1][:-1] if "(" in text and text.endswith(")") else text


def _pdml_time(element, name):
    field = _pdml_field(element, name)
    if field is None:
        return ""
    value = _pdml_field(field, "x509af.utcTime")
    if value is None:
        value = _pdml_field(field, "x509af.generalizedTime")
    return value.get("show", "") if value is not None else ""

def _crypto_certificate_fields(der_bytes):
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        public_key = cert.public_key()

        public_key_algorithm = type(public_key).__name__
        public_key_size = getattr(public_key, "key_size", None)

        curve = None
        if isinstance(public_key, ec.EllipticCurvePublicKey):
            curve = public_key.curve.name

        san_dns = []
        san_ip = []

        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value

            san_dns = [
                name.lower().rstrip(".")
                for name in san.get_values_for_type(x509.DNSName)
            ]

            san_ip = [
                str(address)
                for address in san.get_values_for_type(x509.IPAddress)
            ]
        except x509.ExtensionNotFound:
            pass

        is_ca = None
        try:
            constraints = cert.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            is_ca = constraints.ca
        except x509.ExtensionNotFound:
            pass

        key_usage = []
        try:
            usage = cert.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value

            for name in (
                "digital_signature",
                "content_commitment",
                "key_encipherment",
                "data_encipherment",
                "key_agreement",
                "key_cert_sign",
                "crl_sign",
            ):
                if getattr(usage, name, False):
                    key_usage.append(name)
        except x509.ExtensionNotFound:
            pass

        extended_key_usage = []
        try:
            eku = cert.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            extended_key_usage = [oid.dotted_string for oid in eku]
        except x509.ExtensionNotFound:
            pass

        return {
            "crypto_parsed": True,
            "crypto_public_key_algorithm": public_key_algorithm,
            "crypto_public_key_size": public_key_size,
            "crypto_public_key_curve": curve,
            "crypto_signature_algorithm": cert.signature_algorithm_oid.dotted_string,
            "crypto_subject_alt_names": san_dns,
            "crypto_ip_subject_alt_names": san_ip,
            "crypto_is_ca": is_ca,
            "crypto_key_usage": key_usage,
            "crypto_extended_key_usage": extended_key_usage,
        }

    except Exception:
        return {"crypto_parsed": False}



def _raw_certificates_by_frame(path):
    result = run([
        "-r", str(path),
        "-Y", "tls.handshake.type == 11",
        "-T", "fields",
        "-E", "separator=/t",
        "-E", "occurrence=a",
        "-E", "aggregator=,",
        "-e", "frame.number",
        "-e", "@tls.handshake.certificate",
    ], timeout=300)

    if result.returncode != 0:
        raise RuntimeError(
            result.stderr.strip() or "Raw certificate extraction failed."
        )

    raw_output = result.stdout or ""

    if isinstance(raw_output, bytes):
        raw_output = raw_output.decode("utf-8", errors="replace")

    certificates = {}

    for line in raw_output.splitlines():
        parts = line.split("\t", 1)

        if len(parts) != 2:
            continue

        frame_text, raw_values = parts

        try:
            frame_number = int(frame_text.strip())
        except ValueError:
            continue

        frame_certs = []

        for raw_value in raw_values.split(","):
            hex_value = re.sub(
                r"[^0-9a-fA-F]", "", raw_value.strip()
            )

            if not hex_value or len(hex_value) % 2:
                continue

            try:
                frame_certs.append(bytes.fromhex(hex_value))
            except ValueError:
                continue

        if frame_certs:
            certificates[frame_number] = frame_certs

    return certificates


def _certificates(path):
    result = run([
        "-r", str(path), "-Y", "tls.handshake.type == 11", "-T", "pdml"
    ], timeout=300)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "Certificate extraction failed.")

    try:
        root = ET.fromstring(result.stdout or "<pdml/>")
    except ET.ParseError as exc:
        raise RuntimeError("Invalid certificate PDML returned by TShark.") from exc

    raw_by_frame = _raw_certificates_by_frame(path)
    output = []

    for packet in root.findall("packet"):
        frame = _pdml_field(packet, "frame.number")
        frame_number = frame.get("show", "") if frame is not None else ""
        certificate_index = 0

        for cert in packet.iter("field"):
            if cert.get("name") != "tls.handshake.certificate":
                continue

            signed = _pdml_field(cert, "x509af.signedCertificate_element")
            if signed is None:
                continue

            serial = _pdml_field(signed, "x509af.serialNumber")
            signature = _pdml_field(signed, "x509af.signature_element")
            public_key = _pdml_field(signed, "x509af.subjectPublicKeyInfo_element")
            algorithm = (
                _pdml_field(public_key, "x509af.algorithm.id")
                if public_key is not None else None
            )

            sig_name = signature.get("showname", "") if signature is not None else ""
            if "(" in sig_name and sig_name.endswith(")"):
                sig_name = sig_name.split("(", 1)[1][:-1]

            subject_alt_names = []
            for field in signed.iter("field"):
                if field.get("name") != "x509ce.dNSName":
                    continue

                dns_name = (field.get("show") or field.get("showname") or "").strip()
                if dns_name.lower().startswith("dns name:"):
                    dns_name = dns_name.split(":", 1)[1].strip()

                dns_name = dns_name.rstrip(".").lower()
                if dns_name and dns_name not in subject_alt_names:
                    subject_alt_names.append(dns_name)

            
            der_list = raw_by_frame.get(int(frame_number), [])

            der_bytes = (
                der_list[certificate_index]
                if certificate_index < len(der_list)
                else None
            )

            record = {
                "frame_number": frame_number,
                "certificate_index": certificate_index,
                "subject_alt_names": subject_alt_names,
                "serial_number": serial.get("showname", "").split(": ", 1)[-1] if serial is not None else "",
                "subject": _pdml_dn(signed, "x509af.subject"),
                "issuer": _pdml_dn(signed, "x509af.issuer"),
                "not_before": _pdml_time(signed, "x509af.notBefore"),
                "not_after": _pdml_time(signed, "x509af.notAfter"),
                "signature_algorithm": sig_name,
                "public_key_algorithm": algorithm.get("showname", "").split(": ", 1)[-1] if algorithm is not None else "",
            }

            if der_bytes:
                crypto_fields = _crypto_certificate_fields(der_bytes)
                record.update(crypto_fields)

                if crypto_fields.get("crypto_parsed"):
                    record["subject_alt_names"] = (
                        crypto_fields["crypto_subject_alt_names"]
                    )

            output.append(record)

            certificate_index += 1

    return output


def _tls_fields(path):
    fields = [
        "frame.number",
        "tls.handshake.type",
        "tls.handshake.extensions_server_name",
        "tls.handshake.extensions.supported_version",
        "tls.handshake.version",
        "tls.record.version",
        "tls.handshake.ciphersuite",
        "tls.handshake.extensions_alpn_str",
        "tls.handshake.extensions_supported_group",
        "tls.handshake.extensions_key_share_group",
        "tls.handshake.sig_hash_alg",
        "tls.alert_message",
    ]
    result = run([
        "-r", str(path), "-Y", "tls.handshake.type || tls.alert_message",
        "-T", "fields", "-E", "separator=|", "-E", "occurrence=a",
        *sum((["-e", field] for field in fields), []),
    ], timeout=300)

    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "TLS metadata extraction failed.")

    output = {}

    def split(value):
        return [x.strip() for x in value.split(",") if x.strip()]

    for line in result.stdout.splitlines():
        parts = line.split("|")
        parts += [""] * (len(fields) - len(parts))
        data = dict(zip(fields, parts))
        frame = data["frame.number"].strip()
        if not frame:
            continue

        item = output.setdefault(frame, {
            "sni": "",
            "negotiated_versions": [],
            "supported_versions": [],
            "record_versions": [],
            "legacy_handshake_versions": [],
            "ciphers": [],
            "offered_ciphers": [],
            "selected_ciphers": [],
            "alpn": [],
            "groups": [],
            "key_share_groups": [],
            "signature_algorithms": [],
            "handshake_types": [],
            "tls_alerts": [],
        })

        types = split(data["tls.handshake.type"])
        supported = split(data["tls.handshake.extensions.supported_version"])
        handshake = split(data["tls.handshake.version"])

        if "1" in types and data["tls.handshake.extensions_server_name"]:
            item["sni"] = data["tls.handshake.extensions_server_name"].strip()

        item["handshake_types"].extend(types)
        item["supported_versions"].extend(supported)
        item["legacy_handshake_versions"].extend(handshake)
        item["record_versions"].extend(split(data["tls.record.version"]))
        cipher_values = split(data["tls.handshake.ciphersuite"])

        # Keep the complete observed inventory for compatibility.
        item["ciphers"].extend(cipher_values)

        # ClientHello lists offered suites; ServerHello selects one suite.
        if "1" in types:
            item["offered_ciphers"].extend(cipher_values)

        if "2" in types:
            item["selected_ciphers"].extend(
                x for x in cipher_values if not _grease(x)
            )

        item["alpn"].extend(split(data["tls.handshake.extensions_alpn_str"]))
        item["groups"].extend(split(data["tls.handshake.extensions_supported_group"]))
        item["key_share_groups"].extend(split(data["tls.handshake.extensions_key_share_group"]))
        item["signature_algorithms"].extend(split(data["tls.handshake.sig_hash_alg"]))
        item["tls_alerts"].extend(split(data["tls.alert_message"]))

        # ServerHello selected version: supported_versions extension when present;
        # otherwise legacy ServerHello version (TLS 1.2 or earlier).
        if "2" in types:
            selected = [x for x in supported if not _grease(x)]
            item["negotiated_versions"].extend(selected or handshake)

    for item in output.values():
        for key, values in item.items():
            if isinstance(values, list):
                item[key] = list(dict.fromkeys(values))
    return output


def _classify_tcp_roles(syn_pairs, syn_ack_pairs):
    """Classify TCP endpoints using observed handshake direction."""
    if len(syn_pairs) != 1:
        return {
            "client_ip": "",
            "client_port": "",
            "server_ip": "",
            "server_port": "",
            "role_status": "unknown",
            "role_confidence": "none",
            "role_evidence": (
                "No TCP SYN initiator observed."
                if not syn_pairs
                else "Conflicting TCP SYN initiators observed."
            ),
        }

    client, server = next(iter(syn_pairs))
    confirmed = (server, client) in syn_ack_pairs

    return {
        "client_ip": client[0],
        "client_port": client[1],
        "server_ip": server[0],
        "server_port": server[1],
        "role_status": "confirmed" if confirmed else "initiator_observed",
        "role_confidence": "high" if confirmed else "medium",
        "role_evidence": (
            "TCP SYN initiator and reverse SYN-ACK observed."
            if confirmed
            else "TCP SYN initiator observed; reverse SYN-ACK not observed."
        ),
    }


def parse_capture(path):
    path = Path(path)
    if not path.exists() or not path.is_file() or path.stat().st_size == 0:
        raise ValueError("Capture file is missing or empty.")

    tls_by_frame = _tls_fields(path)

    result = run(["-r", str(path), "-T", "json"], timeout=300)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "TShark could not parse this capture.")

    try:
        packets = json.loads(result.stdout or "[]")
    except json.JSONDecodeError as exc:
        raise RuntimeError("TShark returned invalid JSON.") from exc

    certificates = _certificates(path)
    certs_by_frame = {}
    for cert in certificates:
        certs_by_frame.setdefault(cert["frame_number"], []).append(cert)

    rows, tls_events, dns_queries = [], [], []

    for packet in packets:
        layers = packet.get("_source", {}).get("layers", {})
        timestamp = _timestamp(layers)
        frame = _first(layers, "frame.number")
        length = int(_float(_first(layers, "frame.len")))
        src, dst = _endpoint(layers, "src"), _endpoint(layers, "dst")
        sport, dport = _port(layers, "src"), _port(layers, "dst")
        protocol = _protocol(layers)

        endpoints = sorted((
            f"{src}:{sport}" if src else "",
            f"{dst}:{dport}" if dst else "",
        ))
        flow_key = " ↔ ".join(endpoints) if any(endpoints) else "Unknown flow"
        for certificate in certs_by_frame.get(frame, []):
            certificate["flow"] = flow_key

        tls = tls_by_frame.get(frame, {})
        sni = tls.get("sni") or _first(layers, "tls.handshake.extensions_server_name")
        dns = _values(layers, "dns.qry.name")
        dns_queries.extend(dns)

        retransmissions = bool(
            _values(layers, "tcp.analysis.retransmission")
            or _values(layers, "tcp.analysis.fast_retransmission")
            or _values(layers, "tcp.analysis.spurious_retransmission")
        )
        reset = _first(layers, "tcp.flags.reset") == "1"
        syn = _first(layers, "tcp.flags.syn") == "1"
        ack = _first(layers, "tcp.flags.ack") == "1"
        fin = _first(layers, "tcp.flags.fin") == "1"

        row = {
            "timestamp": timestamp, "frame_number": frame,
            "length": length, "src": src, "dst": dst,
            "srcport": sport, "dstport": dport,
            "protocol": protocol,
            "transport": _transport(layers),
            "flow": flow_key, "sni": sni,
            "tls_versions": ", ".join(tls.get("negotiated_versions", [])),
            "ciphers": ", ".join(tls.get("ciphers", [])),
            "alpn": ", ".join(tls.get("alpn", [])),
            "dns": ", ".join(dns),
            "tcp_retransmission": retransmissions,
            "tcp_reset": reset, "tcp_syn": syn, "tcp_ack": ack, "tcp_fin": fin,
            "tcp_syn_initiator": syn and not ack,
            "tcp_syn_ack": syn and ack,
            "direction": "unknown",
            "tls_alerts": ", ".join(tls.get("tls_alerts", [])),
        }
        rows.append(row)

        if protocol in ("TLS", "QUIC") or tls:
            event = dict(tls)
            event.update({
                "timestamp": timestamp,
                "flow": flow_key,
                "frame_number": frame,
                "src": src, "dst": dst, "sni": sni,
                "certificates": certs_by_frame.get(frame, []),
                "versions": tls.get("negotiated_versions", []),
            })
            tls_events.append(event)

    flows = {}
    for row in rows:
        key = row["flow"]
        flow = flows.setdefault(key, {
            "flow": key, "packets": 0, "bytes": 0,
            "first_seen": row["timestamp"], "last_seen": row["timestamp"],
            "tls_packets": 0, "dns_packets": 0,
            "tcp_retransmissions": 0, "tcp_resets": 0,
            "tcp_syn_packets": 0, "tcp_fin_packets": 0,
            "syn_pairs": set(), "syn_ack_pairs": set(),
            "transports": set(),
            "client_ip": "", "client_port": "",
            "server_ip": "", "server_port": "",
            "role_status": "unknown", "role_confidence": "none",
            "role_evidence": "No TCP handshake evidence.",
            "client_to_server_packets": 0,
            "server_to_client_packets": 0,
            "client_to_server_bytes": 0,
            "server_to_client_bytes": 0,
            "tls_alert_count": 0,
            "sni": set(), "versions": set(), "ciphers": set(),
            "alpn": set(), "groups": set(), "key_share_groups": set(),
        })
        flow["packets"] += 1
        flow["bytes"] += row["length"]
        flow["transports"].add(row["transport"])
        if row["timestamp"] > 0:
            flow["first_seen"] = min(
                flow["first_seen"] or row["timestamp"], row["timestamp"]
            )
            flow["last_seen"] = max(flow["last_seen"], row["timestamp"])
        flow["tls_packets"] += int(row["protocol"] in ("TLS", "QUIC"))
        flow["dns_packets"] += int(row["protocol"] == "DNS")
        flow["tcp_retransmissions"] += int(row["tcp_retransmission"])
        flow["tcp_resets"] += int(row["tcp_reset"])
        flow["tcp_syn_packets"] += int(row["tcp_syn"])
        src_endpoint = (row["src"], row["srcport"])
        dst_endpoint = (row["dst"], row["dstport"])
        if row["tcp_syn_initiator"]:
            flow["syn_pairs"].add((src_endpoint, dst_endpoint))
        if row["tcp_syn_ack"]:
            flow["syn_ack_pairs"].add((src_endpoint, dst_endpoint))
        flow["tcp_fin_packets"] += int(row["tcp_fin"])
        flow["tls_alert_count"] += int(bool(row["tls_alerts"]))
        if row["sni"]:
            flow["sni"].add(row["sni"])
        flow["versions"].update(x for x in row["tls_versions"].split(", ") if x)
        flow["ciphers"].update(x for x in row["ciphers"].split(", ") if x)

        tls = tls_by_frame.get(row["frame_number"], {})
        flow["alpn"].update(tls.get("alpn", []))
        flow["groups"].update(tls.get("groups", []))
        flow["key_share_groups"].update(tls.get("key_share_groups", []))

    # Determine endpoint roles from observed TCP handshake evidence.
    for flow in flows.values():
        flow.update(
            _classify_tcp_roles(
                flow["syn_pairs"],
                flow["syn_ack_pairs"],
            )
        )

    # Count direction only when the TCP initiator is identifiable.
    for row in rows:
        flow = flows[row["flow"]]
        if flow["role_status"] not in ("confirmed", "initiator_observed"):
            continue

        client = (flow["client_ip"], flow["client_port"])
        server = (flow["server_ip"], flow["server_port"])
        src = (row["src"], row["srcport"])
        dst = (row["dst"], row["dstport"])

        if src == client and dst == server:
            row["direction"] = "client_to_server"
            flow["client_to_server_packets"] += 1
            flow["client_to_server_bytes"] += row["length"]
        elif src == server and dst == client:
            row["direction"] = "server_to_client"
            flow["server_to_client_packets"] += 1
            flow["server_to_client_bytes"] += row["length"]

    flow_rows = []
    for flow in flows.values():
        duration = max(0.0, flow["last_seen"] - flow["first_seen"])
        count = flow["packets"]
        total = flow["bytes"]
        flow_rows.append({
            "flow": flow["flow"],
            "endpoint_a": flow["flow"].split(" ↔ ", 1)[0],
            "endpoint_b": (
                flow["flow"].split(" ↔ ", 1)[1]
                if " ↔ " in flow["flow"] else ""
            ),
            "transport": (
                next(iter(flow["transports"]))
                if len(flow["transports"]) == 1
                else "MIXED" if flow["transports"] else "OTHER"
            ),
            "client_ip": flow["client_ip"],
            "client_port": flow["client_port"],
            "server_ip": flow["server_ip"],
            "server_port": flow["server_port"],
            "role_status": flow["role_status"],
            "role_confidence": flow["role_confidence"],
            "role_evidence": flow["role_evidence"],
            "client_to_server_packets": flow["client_to_server_packets"],
            "server_to_client_packets": flow["server_to_client_packets"],
            "client_to_server_bytes": flow["client_to_server_bytes"],
            "server_to_client_bytes": flow["server_to_client_bytes"],
            "packets": count, "bytes": total,
            "duration_seconds": round(duration, 6),
            "avg_packet_size": round(total / count, 2) if count else 0,
            "packets_per_second": round(count / duration, 4) if duration else 0,
            "bytes_per_second": round(total / duration, 4) if duration else 0,
            "tls_packets": flow["tls_packets"],
            "dns_packets": flow["dns_packets"],
            "tcp_retransmissions": flow["tcp_retransmissions"],
            "tcp_resets": flow["tcp_resets"],
            "tcp_syn_packets": flow["tcp_syn_packets"],
            "tcp_fin_packets": flow["tcp_fin_packets"],
            "tls_alert_count": flow["tls_alert_count"],
            "sni": ", ".join(sorted(flow["sni"])),
            "versions": ", ".join(sorted(flow["versions"])),
            "ciphers": ", ".join(sorted(flow["ciphers"])),
            "alpn": ", ".join(sorted(flow["alpn"])),
            "groups": ", ".join(sorted(flow["groups"])),
            "key_share_groups": ", ".join(sorted(flow["key_share_groups"])),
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
            "dns_query_count": len(set(dns_queries)),
            "total_bytes": sum(row["length"] for row in rows),
            "tcp_retransmissions": sum(row["tcp_retransmission"] for row in rows),
            "tcp_resets": sum(row["tcp_reset"] for row in rows),
            "tls_alert_packets": sum(bool(row["tls_alerts"]) for row in rows),
        },
    }
