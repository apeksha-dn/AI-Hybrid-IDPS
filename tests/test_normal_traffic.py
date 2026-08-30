"""Normal/benign traffic should never be flagged as an attack or blocked."""


def test_normal_tcp_handshake_allowed(client):
    # SYN
    r1 = client.post("/packet/detect", json={
        "protocol": "TCP", "length": 60, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
        "src_port": 51000, "dst_port": 443, "flag_syn": True,
    })
    assert r1.status_code == 200

    # SYN-ACK
    r2 = client.post("/packet/detect", json={
        "protocol": "TCP", "length": 60, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.5",
        "src_port": 443, "dst_port": 51000, "flag_syn": True, "flag_ack": True,
    })
    assert r2.status_code == 200

    # A few data packets
    for i in range(5):
        r = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 200, "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1",
            "src_port": 51000, "dst_port": 443, "flag_ack": True, "flag_psh": (i % 2 == 0),
        })
        assert r.status_code == 200
        data = r.json()
        assert data["decision"] == "ALLOW", f"Normal traffic incorrectly flagged: {data}"
        assert data["severity"] == "NORMAL"


def test_normal_dns_lookup_allowed(client):
    req = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": 4242, "dns_is_response": False,
        "src_ip": "10.0.0.7", "dst_ip": "8.8.8.8", "dns_query_name": "example.com",
    })
    assert req.status_code == 200
    assert req.json()["decision"] == "ALLOW"

    resp = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": 4242, "dns_is_response": True,
        "src_ip": "8.8.8.8", "dst_ip": "10.0.0.7", "dns_query_name": "example.com",
        "dns_answers": ["93.184.216.34"],
    })
    assert resp.status_code == 200
    data = resp.json()
    assert data["decision"] == "ALLOW"
    assert len(data["dns_alerts"]) == 0
