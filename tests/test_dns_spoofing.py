def test_dns_legitimate_request_response_no_alert(client):
    txid = 10001
    q = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": txid, "dns_is_response": False,
        "src_ip": "10.1.1.5", "dst_ip": "8.8.8.8", "dns_query_name": "example.org",
    })
    assert q.status_code == 200

    r = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": txid, "dns_is_response": True,
        "src_ip": "8.8.8.8", "dst_ip": "10.1.1.5", "dns_query_name": "example.org",
        "dns_answers": ["93.184.216.34"],
    })
    assert r.status_code == 200
    assert len(r.json()["dns_alerts"]) == 0


def test_dns_unsolicited_response_flagged(client):
    resp = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": 55555, "dns_is_response": True,
        "src_ip": "6.6.6.6", "dst_ip": "10.1.1.9", "dns_query_name": "mybank.com",
        "dns_answers": ["1.2.3.4"],
    })
    data = resp.json()
    assert len(data["dns_alerts"]) >= 1
    assert data["dns_alerts"][0]["attack_type"] == "DNS_SPOOFING"
    assert data["decision"] in ("ALERT", "BLOCK")


def test_dns_conflicting_responses_flagged_critical(client):
    txid = 77777
    client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": txid, "dns_is_response": False,
        "src_ip": "10.1.1.20", "dst_ip": "8.8.8.8", "dns_query_name": "secure-bank.com",
    })
    r1 = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": txid, "dns_is_response": True,
        "src_ip": "8.8.8.8", "dst_ip": "10.1.1.20", "dns_query_name": "secure-bank.com",
        "dns_answers": ["5.5.5.5"],
    })
    assert len(r1.json()["dns_alerts"]) == 0  # first (legitimate-looking) response

    r2 = client.post("/packet/detect", json={
        "protocol": "DNS", "dns_transaction_id": txid, "dns_is_response": True,
        "src_ip": "9.9.9.9", "dst_ip": "10.1.1.20", "dns_query_name": "secure-bank.com",
        "dns_answers": ["66.66.66.66"],
    })
    data = r2.json()
    assert len(data["dns_alerts"]) >= 1
    severities = [a["severity"] for a in data["dns_alerts"]]
    assert "CRITICAL" in severities
    assert data["decision"] == "BLOCK"
