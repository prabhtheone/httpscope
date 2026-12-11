from httpscope.parser import _classify_tcp_roles


def test_confirmed_client_server_roles():
    client = ("192.168.1.10", "52100")
    server = ("93.184.216.34", "443")

    result = _classify_tcp_roles(
        {(client, server)},
        {(server, client)},
    )

    assert result["role_status"] == "confirmed"
    assert result["client_ip"] == client[0]
    assert result["server_ip"] == server[0]


def test_initiator_without_syn_ack():
    client = ("192.168.1.10", "52100")
    server = ("93.184.216.34", "443")

    result = _classify_tcp_roles({(client, server)}, set())

    assert result["role_status"] == "initiator_observed"


def test_missing_handshake_is_unknown():
    result = _classify_tcp_roles(set(), set())

    assert result["role_status"] == "unknown"
    assert result["client_ip"] == ""
    assert result["server_ip"] == ""


def test_conflicting_initiators_are_unknown():
    client = ("192.168.1.10", "52100")
    server = ("93.184.216.34", "443")

    result = _classify_tcp_roles(
        {(client, server), (server, client)},
        set(),
    )

    assert result["role_status"] == "unknown"
