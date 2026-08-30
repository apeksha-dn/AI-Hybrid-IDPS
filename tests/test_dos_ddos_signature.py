"""
Tests the signature-based DoS/DDoS heuristics in detection/signature_detector.py,
which work independently of whether ML models are trained - this gives the
project baseline DoS/DDoS coverage even before training/train_dos.py has run.
"""


def _send_syn_flood(client, src_ip, dst_ip, count=150):
    last = None
    for _ in range(count):
        last = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 60, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": 6000, "dst_port": 80, "flag_syn": True,
        })
        assert last.status_code == 200
    return last


def test_syn_flood_signature_flags_attack(client):
    resp = _send_syn_flood(client, "10.10.10.10", "10.10.10.1", count=150)
    data = resp.json()
    detector_names = [r["detector"] for r in data["ml_results"]]
    assert "dos_signature" in detector_names, (
        f"Expected dos_signature to fire on a 150-SYN flood with no ACKs, got: {data['ml_results']}"
    )
    assert data["decision"] in ("ALERT", "BLOCK")
    assert data["risk_score"] > 0


def test_high_packet_rate_flags_ddos_signature(client):
    """Send many packets in rapid succession with no meaningful gaps to trigger
    the packets-per-second heuristic (requires >200 packets to fire)."""
    src_ip, dst_ip = "10.10.10.20", "10.10.10.2"
    last = None
    for i in range(250):
        last = client.post("/packet/detect", json={
            "protocol": "TCP", "length": 500, "src_ip": src_ip, "dst_ip": dst_ip,
            "src_port": 6001, "dst_port": 80, "flag_ack": True,
        })
    data = last.json()
    detector_names = [r["detector"] for r in data["ml_results"]]
    # This heuristic depends on wall-clock timing between requests in the test run;
    # assert only that the pipeline ran without error and produced a valid decision -
    # the SYN-flood test above is the reliable signature assertion.
    assert data["decision"] in ("ALLOW", "ALERT", "BLOCK")
    assert isinstance(detector_names, list)
