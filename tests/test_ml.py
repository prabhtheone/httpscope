import joblib
from httpscope import ml


def sample_flows(count=20):
    return [
        {
            "flow": f"flow-{i}",
            "packets": 20 + i,
            "bytes": 2000 + i * 100,
            "duration_seconds": 2 + i * 0.1,
            "avg_packet_size": 100,
            "packets_per_second": 10 + i * 0.2,
            "bytes_per_second": 1000 + i * 10,
            "tls_packets": 5 + i % 3,
            "dns_packets": i % 2,
            "tcp_retransmissions": 0,
            "tcp_resets": 0,
            "tls_alert_count": 0,
        }
        for i in range(count)
    ]


def test_ml_handles_small_capture():
    result = ml.analyze([{"flow": "a", "packets": 1}])
    assert result["status"] == "insufficient_data"


def test_baseline_training_saves_reference_stats(tmp_path, monkeypatch):
    baseline = tmp_path / "baseline.joblib"
    monkeypatch.setattr(ml, "BASELINE_PATH", baseline)

    flows = sample_flows()
    count = ml.train_baseline([{"flows": flows}])

    assert count == len(flows)
    assert baseline.exists()

    saved = joblib.load(baseline)
    assert saved["features"] == ml.FEATURES
    assert saved["training_flows"] == len(flows)
    assert "reference_stats" in saved

    for feature in ml.FEATURES:
        assert feature in saved["reference_stats"]


def test_baseline_analysis_returns_score_metadata(tmp_path, monkeypatch):
    baseline = tmp_path / "baseline.joblib"
    monkeypatch.setattr(ml, "BASELINE_PATH", baseline)

    flows = sample_flows()
    ml.train_baseline([{"flows": flows}])
    result = ml.analyze(flows)

    assert result["status"] == "complete"
    assert result["mode"] == "trained_baseline"
    assert result["score_type"] == (
        "negative_isolation_forest_decision_function"
    )
    assert "probability" in result["score_interpretation"]


def test_explanations_use_reference_ranges():
    values = {feature: 0.0 for feature in ml.FEATURES}
    reference = {
        feature: {"min": 0.0, "max": 10.0, "median": 5.0}
        for feature in ml.FEATURES
    }

    values["packets"] = 100.0
    explanation, deviations = ml._explain(values, reference)

    assert len(deviations) == 1
    assert deviations[0]["feature"] == "packets"
    assert "outside observed reference range" in explanation


def test_explanation_does_not_treat_nonzero_rate_as_anomaly():
    values = {feature: 0.0 for feature in ml.FEATURES}
    values["packets_per_second"] = 10.0
    values["bytes_per_second"] = 100.0

    reference = {
        feature: {"min": 0.0, "max": 1000.0, "median": 5.0}
        for feature in ml.FEATURES
    }

    explanation, deviations = ml._explain(values, reference)

    assert deviations == []
    assert "No individual feature" in explanation
