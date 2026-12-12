from httpscope.assessment import _hostname_matches, assess


def test_exact_san_match():
    data = {
        "tls_events": [{"flow": "A", "sni": "example.com"}],
        "certificates": [{
            "flow": "A",
            "frame_number": "10",
            "certificate_index": 0,
            "subject": "CN=example.com",
            "subject_alt_names": ["example.com"],
        }],
    }
    result = assess(data)
    assert result["observed"]["hostname_assessments"][0]["status"] == "match"


def test_wildcard_matches_one_subdomain():
    assert _hostname_matches("www.example.com", "*.example.com")


def test_wildcard_does_not_match_multiple_subdomains():
    assert not _hostname_matches("a.b.example.com", "*.example.com")


def test_wildcard_does_not_match_root_domain():
    assert not _hostname_matches("example.com", "*.example.com")


def test_hostname_mismatch_creates_pki_008():
    data = {
        "tls_events": [{"flow": "A", "sni": "wrong.example.com"}],
        "certificates": [{
            "flow": "A",
            "frame_number": "10",
            "certificate_index": 0,
            "subject": "CN=example.com",
            "subject_alt_names": ["example.com"],
        }],
    }
    result = assess(data)
    assert any(f["id"] == "PKI-008" for f in result["findings"])


def test_missing_certificate_is_not_mismatch():
    data = {
        "tls_events": [{"flow": "A", "sni": "example.com"}],
        "certificates": [],
    }
    result = assess(data)
    assert result["observed"]["hostname_assessments"][0]["status"] == "not_observed"
    assert not any(f["id"] == "PKI-008" for f in result["findings"])


def test_missing_san_is_not_mismatch():
    data = {
        "tls_events": [{"flow": "A", "sni": "example.com"}],
        "certificates": [{
            "flow": "A",
            "frame_number": "10",
            "certificate_index": 0,
            "subject": "CN=example.com",
            "subject_alt_names": [],
        }],
    }
    result = assess(data)
    assert result["observed"]["hostname_assessments"][0]["status"] == "not_observed"
    assert not any(f["id"] == "PKI-008" for f in result["findings"])


def test_hostname_matching_is_case_insensitive_and_ignores_trailing_dot():
    assert _hostname_matches("WWW.Example.COM.", "*.example.com")
