from httpscope.assessment import assess


def make_data(events):
    return {
        "tls_events": events,
        "flows": [],
        "certificates": [],
        "summary": {"packet_count": 10, "tls_alert_packets": 0},
    }


def finding_ids(result):
    return {item["id"] for item in result["findings"]}


def test_weak_client_offer_does_not_trigger_tls_002():
    result = assess(make_data([{
        "handshake_types": ["1"],
        "ciphers": ["0x000a", "0x1301"],
        "offered_ciphers": ["0x000a", "0x1301"],
        "selected_ciphers": [],
    }]))

    assert "TLS-002" not in finding_ids(result)


def test_weak_server_selected_cipher_triggers_tls_002():
    result = assess(make_data([{
        "handshake_types": ["2"],
        "ciphers": ["0x000a"],
        "offered_ciphers": [],
        "selected_ciphers": ["0x000a"],
    }]))

    assert "TLS-002" in finding_ids(result)


def test_strong_selected_cipher_does_not_trigger_tls_002():
    result = assess(make_data([{
        "handshake_types": ["1"],
        "offered_ciphers": ["0x000a", "0x1301"],
        "selected_ciphers": [],
        "ciphers": ["0x000a", "0x1301"],
    }, {
        "handshake_types": ["2"],
        "offered_ciphers": [],
        "selected_ciphers": ["0x1301"],
        "ciphers": ["0x1301"],
    }]))

    assert "TLS-002" not in finding_ids(result)


def test_grease_cipher_is_not_reported_as_weak():
    result = assess(make_data([{
        "handshake_types": ["1", "2"],
        "ciphers": ["0x0a0a", "0x1301"],
        "offered_ciphers": ["0x0a0a", "0x1301"],
        "selected_ciphers": ["0x1301"],
    }]))

    assert "TLS-002" not in finding_ids(result)
    assert "0x0a0a" not in result["observed"]["cipher_suites"]


def test_offered_and_negotiated_ciphers_are_separate():
    result = assess(make_data([{
        "handshake_types": ["1"],
        "ciphers": ["0x000a", "0x1301"],
        "offered_ciphers": ["0x000a", "0x1301"],
        "selected_ciphers": [],
    }, {
        "handshake_types": ["2"],
        "ciphers": ["0x1301"],
        "offered_ciphers": [],
        "selected_ciphers": ["0x1301"],
    }]))

    observed = result["observed"]

    assert "0x000a" in observed["offered_cipher_suites"]
    assert "0x1301" in observed["negotiated_cipher_suites"]
    assert "0x000a" not in observed["negotiated_cipher_suites"]
