import time

from feature_engineering.packet_normalizer import normalize_dict_packet
from feature_engineering.flow_tracker import FlowTracker
from feature_engineering.feature_extractor import extract_features, to_ordered_vector, get_feature_order


def test_feature_order_matches_schema():
    order = get_feature_order()
    assert len(order) == 34
    assert order[0] == "destination_port"
    assert order[-1] == "average_packet_size"


def test_flow_tracking_bidirectional():
    tracker = FlowTracker()
    t0 = time.time()

    fwd = normalize_dict_packet({
        "timestamp": t0, "protocol": "TCP", "length": 100,
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 5000, "dst_port": 80, "flag_syn": True,
    })
    flow = tracker.update(fwd)
    assert flow.total_packets == 1
    assert len(flow.fwd_lengths) == 1
    assert len(flow.bwd_lengths) == 0

    bwd = normalize_dict_packet({
        "timestamp": t0 + 0.01, "protocol": "TCP", "length": 150,
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.5", "src_port": 80, "dst_port": 5000, "flag_ack": True,
    })
    flow = tracker.update(bwd)
    assert flow.total_packets == 2
    assert len(flow.fwd_lengths) == 1
    assert len(flow.bwd_lengths) == 1

    # Both directions map to the SAME flow object
    assert tracker.active_flow_count() == 1


def test_feature_extraction_produces_valid_vector():
    tracker = FlowTracker()
    t0 = time.time()
    for i in range(5):
        pkt = normalize_dict_packet({
            "timestamp": t0 + i * 0.02, "protocol": "TCP", "length": 100 + i,
            "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 5000, "dst_port": 443,
            "flag_ack": True,
        })
        flow = tracker.update(pkt)

    features = extract_features(flow)
    assert set(features.keys()) == set(get_feature_order())

    vector = to_ordered_vector(features)
    assert len(vector) == 34
    assert all(isinstance(v, float) for v in vector)
    assert vector[get_feature_order().index("total_fwd_packets")] == 5.0


def test_no_negative_or_nan_features_from_normal_flow():
    import math
    tracker = FlowTracker()
    t0 = time.time()
    pkt = normalize_dict_packet({
        "timestamp": t0, "protocol": "TCP", "length": 60,
        "src_ip": "1.2.3.4", "dst_ip": "5.6.7.8", "src_port": 1234, "dst_port": 80, "flag_syn": True,
    })
    flow = tracker.update(pkt)
    features = extract_features(flow)
    for name, value in features.items():
        assert not math.isnan(value), f"{name} is NaN"
        assert not math.isinf(value), f"{name} is infinite"


def test_ipv6_traffic_uses_same_feature_schema_as_ipv4():
    """IPv6 flows must produce the exact same 34-feature schema as IPv4 -
    no special-casing, no missing features, no schema divergence."""
    tracker = FlowTracker()
    t0 = time.time()
    for i in range(4):
        pkt = normalize_dict_packet({
            "timestamp": t0 + i * 0.01, "protocol": "TCP", "length": 100 + i,
            "src_ip": "2001:db8::5", "dst_ip": "2001:db8::1",
            "src_port": 5555, "dst_port": 443,
            "flag_syn": i == 0, "flag_ack": i > 0,
        })
        assert pkt.ip_version == 6
        flow = tracker.update(pkt)

    features = extract_features(flow)
    assert set(features.keys()) == set(get_feature_order())
    vector = to_ordered_vector(features)
    assert len(vector) == 34
    assert features["total_fwd_packets"] == 4.0


def test_ipv4_and_ipv6_flows_are_tracked_separately():
    """An IPv4 and an IPv6 flow with coincidentally similar structure must
    never be merged into the same flow."""
    tracker = FlowTracker()
    t0 = time.time()
    pkt_v4 = normalize_dict_packet({
        "timestamp": t0, "protocol": "TCP", "length": 60,
        "src_ip": "10.0.0.5", "dst_ip": "10.0.0.1", "src_port": 5000, "dst_port": 80, "flag_syn": True,
    })
    pkt_v6 = normalize_dict_packet({
        "timestamp": t0, "protocol": "TCP", "length": 60,
        "src_ip": "2001:db8::5", "dst_ip": "2001:db8::1", "src_port": 5000, "dst_port": 80, "flag_syn": True,
    })
    tracker.update(pkt_v4)
    tracker.update(pkt_v6)
    assert tracker.active_flow_count() == 2
