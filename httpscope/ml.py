import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from config import BASELINE_PATH

FEATURES = [
    "packets", "bytes", "duration_seconds", "avg_packet_size",
    "packets_per_second", "bytes_per_second", "tls_packets", "dns_packets",
]

def _matrix(flows):
    frame = pd.DataFrame(flows)
    for col in FEATURES:
        if col not in frame:
            frame[col] = 0
    return frame[FEATURES].replace([np.inf, -np.inf], np.nan).fillna(0)

def train_baseline(captures):
    frames = [_matrix(c["flows"]) for c in captures if c.get("flows")]
    if not frames:
        raise ValueError("No flow records found in baseline captures.")
    X = pd.concat(frames, ignore_index=True)
    if len(X) < 10:
        raise ValueError("At least 10 flow records are required to train a baseline.")
    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("detector", IsolationForest(n_estimators=300, contamination="auto", random_state=42)),
    ])
    model.fit(X)
    joblib.dump({"model": model, "features": FEATURES, "training_flows": len(X)}, BASELINE_PATH)
    return len(X)

def analyze(flows):
    if len(flows) < 5:
        return {"status": "insufficient_data", "message": "At least five flows are needed for exploratory anomaly analysis.", "anomalies": []}
    X = _matrix(flows)
    if BASELINE_PATH.exists():
        saved = joblib.load(BASELINE_PATH)
        model = saved["model"]
        mode = "trained_baseline"
        note = f"Compared with a locally trained baseline ({saved.get('training_flows', 'unknown')} flows)."
    else:
        model = Pipeline([
            ("imputer", SimpleImputer(strategy="median")),
            ("detector", IsolationForest(n_estimators=200, contamination="auto", random_state=42)),
        ])
        model.fit(X)
        mode = "exploratory_within_capture"
        note = "No trusted baseline is installed. These are relative outliers within this capture, not proof of malicious behaviour."
    predictions = model.predict(X)
    scores = model.decision_function(X)
    anomalies = []
    for i, pred in enumerate(predictions):
        if pred == -1:
            anomalies.append({
                "flow": flows[i].get("flow", f"flow-{i}"),
                "anomaly_score": round(float(-scores[i]), 5),
                "features": {k: flows[i].get(k, 0) for k in FEATURES},
                "explanation": "This flow differs from the model's learned traffic profile. Review its volume, duration and packet-rate evidence.",
            })
    return {"status": "complete", "mode": mode, "note": note,
            "flow_count": len(flows), "anomaly_count": len(anomalies), "anomalies": anomalies}
