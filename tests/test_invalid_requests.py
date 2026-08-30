def test_packet_detect_invalid_protocol_rejected(client):
    resp = client.post("/packet/detect", json={"protocol": "BOGUS_PROTOCOL"})
    assert resp.status_code == 422


def test_packet_detect_missing_protocol_rejected(client):
    resp = client.post("/packet/detect", json={"src_ip": "10.0.0.1"})
    assert resp.status_code == 422


def test_packet_detect_invalid_port_rejected(client):
    resp = client.post("/packet/detect", json={"protocol": "TCP", "src_port": 99999})
    assert resp.status_code == 422  # port must be 0-65535


def test_detect_empty_body_rejected(client):
    resp = client.post("/detect", json={})
    assert resp.status_code == 422


def test_detect_non_json_body_rejected(client):
    resp = client.post("/detect", content="not json", headers={"Content-Type": "application/json"})
    assert resp.status_code == 422


def test_unknown_route_returns_404(client):
    resp = client.get("/this/route/does/not/exist")
    assert resp.status_code == 404


def test_wrong_http_method_returns_405(client):
    resp = client.get("/detect")  # /detect is POST-only
    assert resp.status_code == 405
