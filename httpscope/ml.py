import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from config import BASELINE_PATH

FEATURES = [
    "packets", "bytes", "duration_seconds", "avg_packet_size",
    "packets_per_second", "bytes_per_second", "tls_packets",
    "dns_packets", "tcp_retransmissions", "tcp_resets",
    "tls_alert_count",
]


def _matrix(flows):
    frame = pd.DataFrame(flows).copy()
    for col in FEATURES:
        if col not in frame:
            frame[col] = 0
    return frame[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)


def _model():
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("detector", IsolationForest(
            n_estimators=300, contamination="auto", random_state=42
        )),
    ])


def train_baseline(captures):
    frames = [_matrix(c["flows"]) for c in captures if c.get("flows")]
    if not frames:
        raise ValueError("No flow records found in baseline captures.")

    X = pd.concat(frames, ignore_index=True)
    if len(X) < 10:
        raise ValueError("At least 10 flow records are required.")

    model = _model()
    model.fit(X)

    joblib.dump({
        "model": model,
        "features": FEATURES,
        "training_flows": len(X),
    }, BASELINE_PATH)

    return len(X)


def analyze(flows):
    if len(flows) < 5:
        return {
            "status": "insufficient_data",
            "message": "At least five flows are needed for anomaly analysis.",
            "anomalies": [],
        }

    X = _matrix(flows)
    mode = "exploratory_within_capture"

    if BASELINE_PATH.exists():
        saved = joblib.load(BASELINE_PATH)
        if saved.get("features") == FEATURES:
            model = saved["model"]
            mode = "trained_baseline"
            note = (
                "Compared with a locally trained baseline "
                f"({saved.get('training_flows', 'unknown')} flows)."
            )
        else:
            model = _model()
            model.fit(X)
            note = "Saved baseline has an older feature schema. Exploratory analysis used; retrain the baseline."
    else:
        model = _model()
        model.fit(X)
        note = "No compatible trusted baseline is installed. These are relative outliers within this capture, not proof of malicious behaviour."

    predictions = model.predict(X)
    scores = model.decision_function(X)
    anomalies = []

    for i, prediction in enumerate(predictions):
        if prediction != -1:
            continue

        flow = flows[i]
        values = {k: float(X.iloc[i][k]) for k in FEATURES}
        reasons = []

        if values["tcp_retransmissions"] > 0:
            reasons.append("TCP retransmissions observed")
        if values["tcp_resets"] > 0:
            reasons.append("TCP resets observed")
        if values["tls_alert_count"] > 0:
            reasons.append("TLS alert indicators observed")
        if values["packets_per_second"] > 0:
            reasons.append("packet rate differs from learned traffic profile")
        if values["bytes_per_second"] > 0:
            reasons.append("byte rate differs from learned traffic profile")
        if not reasons:
            reasons.append("flow volume or duration differs from learned traffic profile")

        anomalies.append({
            "flow": flow.get("flow", f"flow-{i}"),
            "anomaly_score": round(float(-scores[i]), 5),
            "features": values,
            "explanation": "; ".join(reasons),
        })

    return {
        "status": "complete",
        "mode": mode,
        "note": note,
        "flow_count": len(flows),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "features_used": FEATURES,
    }
