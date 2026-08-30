def test_detect_persists_event(client):
    from tests.test_feature_validation import VALID_FEATURES
    resp = client.post("/detect", json=VALID_FEATURES)
    assert resp.status_code == 200
    event_id = resp.json()["event_id"]
    assert event_id > 0

    get_resp = client.get(f"/events/{event_id}")
    assert get_resp.status_code == 200
    event = get_resp.json()
    assert event["event_id"] == event_id
    assert event["decision"] in ("ALLOW", "ALERT", "BLOCK")
    assert isinstance(event["reasons"], list)


def test_get_nonexistent_event_returns_404(client):
    resp = client.get("/events/999999999")
    assert resp.status_code == 404


def test_list_events_returns_list(client):
    resp = client.get("/events?limit=5")
    assert resp.status_code == 200
    events = resp.json()
    assert isinstance(events, list)
    assert len(events) <= 5


def test_list_events_filter_by_decision(client):
    resp = client.get("/events?decision=ALLOW&limit=100")
    assert resp.status_code == 200
    for event in resp.json():
        assert event["decision"] == "ALLOW"


def test_packet_detect_persists_arp_alert(client):
    ip = "192.168.99.99"
    client.post("/packet/detect", json={
        "protocol": "ARP", "arp_op": 2, "arp_sender_ip": ip, "arp_sender_mac": "aa:bb:cc:dd:ee:01",
    })
    client.post("/packet/detect", json={
        "protocol": "ARP", "arp_op": 2, "arp_sender_ip": ip, "arp_sender_mac": "aa:bb:cc:dd:ee:02",
    })

    resp = client.get("/spoofing/status")
    assert resp.status_code == 200
    data = resp.json()
    assert any(a["affected_ip"] == ip for a in data["recent_arp_alerts"])


def test_statistics_reflects_stored_events(client):
    from tests.test_feature_validation import VALID_FEATURES
    before = client.get("/statistics").json()["total_events"]
    client.post("/detect", json=VALID_FEATURES)
    after = client.get("/statistics").json()["total_events"]
    assert after == before + 1
