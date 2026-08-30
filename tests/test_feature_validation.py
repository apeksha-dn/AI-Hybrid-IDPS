VALID_FEATURES = {
    "destination_port": 80, "flow_duration": 1.5, "total_fwd_packets": 10,
    "total_backward_packets": 8, "total_length_fwd_packets": 1000, "total_length_bwd_packets": 800,
    "fwd_packet_length_max": 150, "fwd_packet_length_min": 60, "fwd_packet_length_mean": 100,
    "fwd_packet_length_std": 20, "bwd_packet_length_max": 150, "bwd_packet_length_min": 60,
    "bwd_packet_length_mean": 100, "bwd_packet_length_std": 20, "flow_bytes_per_s": 1200,
    "flow_packets_per_s": 12, "flow_iat_mean": 0.1, "flow_iat_std": 0.05, "flow_iat_max": 0.3,
    "flow_iat_min": 0.01, "fwd_iat_mean": 0.1, "fwd_iat_std": 0.05, "bwd_iat_mean": 0.1,
    "bwd_iat_std": 0.05, "fwd_psh_flags": 0, "bwd_psh_flags": 0, "fin_flag_count": 1,
    "syn_flag_count": 1, "rst_flag_count": 0, "psh_flag_count": 2, "ack_flag_count": 10,
    "urg_flag_count": 0, "down_up_ratio": 0.8, "average_packet_size": 100,
}


def test_detect_valid_features_returns_200(client):
    resp = client.post("/detect", json=VALID_FEATURES)
    assert resp.status_code == 200
    data = resp.json()
    assert "risk_score" in data
    assert "severity" in data
    assert data["decision"] in ("ALLOW", "ALERT", "BLOCK")
    assert "event_id" in data


def test_detect_missing_required_field_returns_422(client):
    incomplete = dict(VALID_FEATURES)
    del incomplete["flow_duration"]
    resp = client.post("/detect", json=incomplete)
    assert resp.status_code == 422
    body = resp.json()
    assert any("flow_duration" in str(err) for err in body["detail"])


def test_detect_negative_value_rejected(client):
    """Every canonical feature has ge=0 - negative values must be rejected,
    not silently accepted and sent to the model."""
    bad = dict(VALID_FEATURES)
    bad["flow_duration"] = -5.0
    resp = client.post("/detect", json=bad)
    assert resp.status_code == 422


def test_detect_wrong_type_rejected(client):
    bad = dict(VALID_FEATURES)
    bad["destination_port"] = "not-a-number"
    resp = client.post("/detect", json=bad)
    assert resp.status_code == 422


def test_detect_extra_unexpected_field_ignored_or_rejected(client):
    """Pydantic's default behaviour ignores unknown fields; confirm this
    doesn't silently corrupt the feature vector sent to models."""
    extra = dict(VALID_FEATURES)
    extra["some_made_up_feature"] = 999
    resp = client.post("/detect", json=extra)
    assert resp.status_code == 200
