"""
Tests the trained ML detectors via /detect. Each test SKIPS (not fails) if
that detector isn't trained yet, since we can't test a real model that
doesn't exist without faking one - which this project explicitly forbids.

Once you run training/prepare_dataset.py + training/train_<name>.py on the
real CIC-IDS-2017 data, re-running pytest will automatically pick these up.
"""
import pytest

BENIGN_LIKE = {
    "destination_port": 443, "flow_duration": 2000000, "total_fwd_packets": 12,
    "total_backward_packets": 10, "total_length_fwd_packets": 1200, "total_length_bwd_packets": 1000,
    "fwd_packet_length_max": 150, "fwd_packet_length_min": 60, "fwd_packet_length_mean": 100,
    "fwd_packet_length_std": 20, "bwd_packet_length_max": 150, "bwd_packet_length_min": 60,
    "bwd_packet_length_mean": 100, "bwd_packet_length_std": 20, "flow_bytes_per_s": 1100,
    "flow_packets_per_s": 11, "flow_iat_mean": 90000, "flow_iat_std": 40000, "flow_iat_max": 200000,
    "flow_iat_min": 5000, "fwd_iat_mean": 90000, "fwd_iat_std": 40000, "bwd_iat_mean": 95000,
    "bwd_iat_std": 42000, "fwd_psh_flags": 1, "bwd_psh_flags": 1, "fin_flag_count": 1,
    "syn_flag_count": 1, "rst_flag_count": 0, "psh_flag_count": 2, "ack_flag_count": 20,
    "urg_flag_count": 0, "down_up_ratio": 0.83, "average_packet_size": 100,
}

DOS_LIKE = {
    "destination_port": 80, "flow_duration": 50000, "total_fwd_packets": 500,
    "total_backward_packets": 2, "total_length_fwd_packets": 20000, "total_length_bwd_packets": 100,
    "fwd_packet_length_max": 60, "fwd_packet_length_min": 20, "fwd_packet_length_mean": 40,
    "fwd_packet_length_std": 5, "bwd_packet_length_max": 50, "bwd_packet_length_min": 50,
    "bwd_packet_length_mean": 50, "bwd_packet_length_std": 0, "flow_bytes_per_s": 402000,
    "flow_packets_per_s": 10040, "flow_iat_mean": 100, "flow_iat_std": 50, "flow_iat_max": 500,
    "flow_iat_min": 1, "fwd_iat_mean": 100, "fwd_iat_std": 50, "bwd_iat_mean": 25000,
    "bwd_iat_std": 1000, "fwd_psh_flags": 0, "bwd_psh_flags": 0, "fin_flag_count": 0,
    "syn_flag_count": 500, "rst_flag_count": 0, "psh_flag_count": 0, "ack_flag_count": 2,
    "urg_flag_count": 0, "down_up_ratio": 0.004, "average_packet_size": 40,
}


def _detector_loaded(models_loaded_status, name):
    return models_loaded_status.get(name, {}).get("loaded", False)


@pytest.mark.parametrize("detector_name", ["dos", "ddos", "botnet", "bruteforce", "sqli"])
def test_supervised_detector_runs_when_loaded(client, models_loaded_status, detector_name):
    if not _detector_loaded(models_loaded_status, detector_name):
        pytest.skip(
            f"'{detector_name}' model not trained yet - run training/prepare_dataset.py "
            f"and training/train_{detector_name}.py against the real CIC-IDS-2017 dataset, "
            f"then re-run this test."
        )

    resp = client.post("/detect", json=DOS_LIKE)
    assert resp.status_code == 200
    data = resp.json()
    detector_names = [r["detector"] for r in data["ml_results"]]
    assert detector_name in detector_names, (
        f"Detector '{detector_name}' is loaded but did not return a prediction: {data['ml_results']}"
    )


def test_anomaly_detector_runs_when_loaded(client, models_loaded_status):
    if not models_loaded_status.get("anomaly", {}).get("loaded", False):
        pytest.skip("Anomaly model not trained yet - run training/train_anomaly.py first.")

    resp = client.post("/detect", json=DOS_LIKE)
    assert resp.status_code == 200
    data = resp.json()
    assert data["anomaly_result"] is not None
    assert "limitation" in data["anomaly_result"]
    assert "cannot guarantee detection of all zero-day attacks" in data["anomaly_result"]["limitation"]
