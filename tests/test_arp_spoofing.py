def test_arp_legitimate_traffic_no_alert(client):
    resp = client.post("/packet/detect", json={
        "protocol": "ARP", "arp_op": 2,
        "arp_sender_ip": "172.16.5.1", "arp_sender_mac": "11:11:11:11:11:11",
    })
    assert resp.status_code == 200
    assert len(resp.json()["arp_alerts"]) == 0


def test_arp_spoofing_mac_change_detected(client):
    ip = "172.16.5.2"
    r1 = client.post("/packet/detect", json={
        "protocol": "ARP", "arp_op": 2, "arp_sender_ip": ip, "arp_sender_mac": "22:22:22:22:22:22",
    })
    assert len(r1.json()["arp_alerts"]) == 0  # first sighting, nothing to compare against

    r2 = client.post("/packet/detect", json={
        "protocol": "ARP", "arp_op": 2, "arp_sender_ip": ip, "arp_sender_mac": "de:ad:be:ef:00:99",
    })
    data = r2.json()
    assert len(data["arp_alerts"]) >= 1
    alert = data["arp_alerts"][0]
    assert alert["attack_type"] == "ARP_SPOOFING"
    assert alert["affected_ip"] == ip
    assert alert["previous_mac"] == "22:22:22:22:22:22"
    assert alert["observed_mac"] == "de:ad:be:ef:00:99"
    assert data["severity"] in ("MEDIUM", "HIGH", "CRITICAL")
    assert data["decision"] in ("ALERT", "BLOCK")


def test_gateway_arp_spoof_is_critical(client):
    """Requires arp_detection.gateway_ip/gateway_mac to be configured; if not
    configured, this degrades to the generic MAC-change check, which is still
    exercised by test_arp_spoofing_mac_change_detected above."""
    from config.settings import get_config
    config = get_config()
    if not config["arp_detection"].get("gateway_ip"):
        import pytest
        pytest.skip("gateway_ip not configured in config.yaml - gateway-specific check not active")
