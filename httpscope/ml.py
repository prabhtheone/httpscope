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
        frame[col] = pd.to_numeric(frame[col], errors="coerce")

    return frame[FEATURES].replace(
        [np.inf, -np.inf], np.nan
    ).fillna(0)


def _model():
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median")),
        ("detector", IsolationForest(
            n_estimators=300,
            contamination="auto",
            random_state=42,
        )),
    ])


def _reference_stats(frame):
    stats = {}

    for feature in FEATURES:
        values = frame[feature].dropna().astype(float)
        if not values.empty:
            stats[feature] = {
                "min": float(values.min()),
                "max": float(values.max()),
                "median": float(values.median()),
            }

    return stats


def _explain(values, reference_stats):
    deviations = []

    for feature in FEATURES:
        reference = reference_stats.get(feature)
        if not reference:
            continue

        value = values[feature]
        minimum = reference["min"]
        maximum = reference["max"]

        if value < minimum or value > maximum:
            deviations.append({
                "feature": feature,
                "value": value,
                "reference_min": minimum,
                "reference_max": maximum,
            })

    if deviations:
        explanation = "; ".join(
            f"{item['feature']}={item['value']:.3f} outside "
            f"observed reference range "
            f"[{item['reference_min']:.3f}, "
            f"{item['reference_max']:.3f}]"
            for item in deviations
        )
    elif reference_stats:
        explanation = (
            "Isolation Forest flagged a multivariate traffic pattern. "
            "No individual feature was outside its observed reference range."
        )
    else:
        explanation = (
            "Isolation Forest flagged this flow, but feature-level "
            "reference statistics are unavailable."
        )

    return explanation, deviations


def train_baseline(captures):
    frames = [
        _matrix(c["flows"])
        for c in captures
        if c.get("flows")
    ]

    if not frames:
        raise ValueError("No flow records found in baseline captures.")

    X = pd.concat(frames, ignore_index=True)

    if len(X) < 10:
        raise ValueError("At least 10 flow records are required.")

    model = _model()
    model.fit(X)

    BASELINE_PATH.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump({
        "model": model,
        "features": FEATURES,
        "training_flows": len(X),
        "reference_stats": _reference_stats(X),
        "baseline_note": (
            "Local reference profile. Training-data cleanliness "
            "and provenance have not been independently verified."
        ),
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
    reference_stats = _reference_stats(X)

    if BASELINE_PATH.exists():
        saved = joblib.load(BASELINE_PATH)

        if saved.get("features") == FEATURES:
            model = saved["model"]
            mode = "trained_baseline"
            reference_stats = saved.get("reference_stats", {})

            note = (
                "Compared with a locally trained reference profile "
                f"({saved.get('training_flows', 'unknown')} flows). "
                "Baseline cleanliness has not been independently verified."
            )
        else:
            model = _model()
            model.fit(X)
            note = (
                "Saved baseline has an older feature schema. "
                "Exploratory analysis used; retrain the baseline."
            )
    else:
        model = _model()
        model.fit(X)
        note = (
            "No compatible baseline is installed. Results are relative "
            "outliers within this capture, not proof of malicious behaviour."
        )

    predictions = model.predict(X)
    scores = model.decision_function(X)
    anomalies = []

    for i, prediction in enumerate(predictions):
        if prediction != -1:
            continue

        values = {
            key: float(X.iloc[i][key])
            for key in FEATURES
        }

        explanation, deviations = _explain(
            values, reference_stats
        )

        flow = flows[i]

        anomalies.append({
            "flow": flow.get("flow", f"flow-{i}"),
            "anomaly_score": round(float(-scores[i]), 5),
            "features": values,
            "deviation_features": deviations,
            "explanation": explanation,
        })

    return {
        "status": "complete",
        "mode": mode,
        "note": note,
        "flow_count": len(flows),
        "anomaly_count": len(anomalies),
        "anomalies": anomalies,
        "features_used": FEATURES,
        "score_type": "negative_isolation_forest_decision_function",
        "score_interpretation": (
            "Relative model score; higher means more anomalous. "
            "It is not an attack probability or a calibrated risk score."
        ),
    }
