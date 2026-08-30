def test_normal_few_connections_no_port_scan_alert(client):
    for port in [80, 443, 22]:
        resp = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 60, "src_ip": "10.5.5.5", "dst_ip": "10.5.5.1",
            "src_port": 6000, "dst_port": port, "flag_syn": True,
        })
        data = resp.json()
        assert data["port_scan_alerts"] == []


def test_port_scan_pattern_detected(client):
    """A single source contacting 15+ distinct destination ports within the
    detection window must trigger a port_scan alert, escalate risk, and be
    reflected in the decision - using a fresh source IP so no other test's
    cooldown state interferes."""
    src_ip, dst_ip = "10.6.6.50", "10.6.6.1"
    fired_alert = None
    fired_decision = None

    for port in range(4000, 4020):  # 20 distinct ports, above the threshold of 15
        resp = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 60, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": 7002, "dst_port": port, "flag_syn": True,
        })
        data = resp.json()
        if data["port_scan_alerts"]:
            fired_alert = data["port_scan_alerts"][0]
            fired_decision = data["decision"]
            break

    assert fired_alert is not None, "Expected port_scan detector to fire during a 20-distinct-port scan"
    assert fired_alert["source_ip"] == src_ip
    assert "port scan" in fired_alert["reason"].lower()
    assert fired_decision in ("ALERT", "BLOCK")


def test_port_scan_persisted_to_spoofing_or_events(client):
    """A fired port scan alert must show up in the event's contributing
    detector attribution (by_detector stats / event.detector field)."""
    src_ip, dst_ip = "10.6.6.60", "10.6.6.2"
    event_id = None
    for port in range(5000, 5020):
        resp = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 60, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": 7003, "dst_port": port, "flag_syn": True,
        })
        data = resp.json()
        if data["port_scan_alerts"]:
            event_id = data["event_id"]
            break

    assert event_id is not None
    event = client.get(f"/events/{event_id}").json()
    assert "port_scan" in event["detector"]
