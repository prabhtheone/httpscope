from httpscope.assessment import assess

def test_deprecated_tls_is_flagged():
    data = {"tls_events":[{"versions":["0x0301"],"ciphers":[],"sni":"example.test","certificate_fields":[]}],
            "summary":{"packet_count":1,"flow_count":1,"tls_event_count":1,"dns_query_count":0,"total_bytes":100}}
    result = assess(data)
    assert any(f["id"] == "TLS-001" for f in result["findings"])

def test_empty_capture_finding():
    data = {"tls_events":[],"summary":{"packet_count":0,"flow_count":0,"tls_event_count":0,"dns_query_count":0,"total_bytes":0}}
    result = assess(data)
    assert any(f["id"] == "CAP-001" for f in result["findings"])
