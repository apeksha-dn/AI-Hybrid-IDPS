def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["app_name"] == "AI-Hybrid-IDPS"
    assert data["uptime_seconds"] >= 0


def test_status(client):
    resp = client.get("/status")
    assert resp.status_code == 200
    data = resp.json()
    assert "models_loaded" in data
    assert "models_total" in data
    assert data["models_total"] == 6  # dos, ddos, botnet, bruteforce, sqli, anomaly
    assert "prevention" in data
    assert data["prevention"]["dry_run"] is True  # must default to safe


def test_config_endpoint(client):
    resp = client.get("/config")
    assert resp.status_code == 200
    data = resp.json()
    assert "risk_engine" in data
    assert "prevention" in data
    assert data["prevention"]["dry_run"] is True
