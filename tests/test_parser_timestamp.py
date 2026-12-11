from datetime import datetime, timezone

from httpscope.parser import _timestamp


def test_iso_timestamp_with_nanoseconds():
    layers = {
        "frame": {
            "frame.time_epoch": "2026-12-11T19:33:00.285478000Z"
        }
    }
    result = _timestamp(layers)
    expected = datetime(
        2026, 12, 11, 19, 33, 0, 285478,
        tzinfo=timezone.utc
    ).timestamp()

    assert abs(result - expected) < 0.000001


def test_numeric_epoch_timestamp():
    layers = {"frame": {"frame.time_epoch": "1797017580.285478"}}
    assert _timestamp(layers) == 1797017580.285478


def test_missing_timestamp_returns_zero():
    assert _timestamp({"frame": {}}) == 0.0
