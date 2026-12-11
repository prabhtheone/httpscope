from httpscope.ml import analyze

def test_ml_handles_small_capture():
    result = analyze([{"flow":"a","packets":1}])
    assert result["status"] == "insufficient_data"
