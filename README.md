# SECUREHTTPSCOPE — AI-POWERED HTTPS TRAFFIC INTELLIGENCE

**A PASSIVE NETWORK-SECURITY ANALYSIS PLATFORM WITH MACHINE-LEARNING-DRIVEN ANOMALY DETECTION**

HTTPScope analyzes PCAP/PCAPNG files and authorized local captures to assess observable HTTPS/TLS security posture and identify statistically unusual traffic patterns. It does **not** decrypt HTTPS payloads or perform active attacks.

---

# THE MACHINE-LEARNING ENGINE POWERING SECUREHTTPSCOPE

The machine-learning implementation in this repository is **used by the full SecureHTTPScope Android application**. It is not just a separate experiment or a standalone demo: this is the ML engine integrated into the Android project to analyze network-traffic metadata and detect unusual traffic patterns.

**[OPEN THE ML ENGINE SOURCE — `httpscope/ml.py`](https://github.com/prabhtheone/httpscope/blob/main/httpscope/ml.py)**

The implementation uses **Isolation Forest**, an unsupervised anomaly-detection algorithm, inside a Scikit-learn pipeline. It processes network-flow metadata and identifies flows that differ from learned or capture-local statistical patterns.

## MODEL SPECIFICATION

| Component | Implementation |
|---|---|
| Algorithm | Isolation Forest |
| Learning approach | Unsupervised anomaly detection |
| Estimators | 300 |
| Contamination | `auto` |
| Random state | 42 |
| Preprocessing | Median imputation |
| Model pipeline | Scikit-learn Pipeline |
| Serialization | Joblib |
| Minimum training data | 10 flow records |
| Minimum analysis batch | 5 flows |

## ELEVEN-DIMENSIONAL TRAFFIC FEATURE VECTOR

The model uses **11 numerical traffic features**:

1. `packets`
2. `bytes`
3. `duration_seconds`
4. `avg_packet_size`
5. `packets_per_second`
6. `bytes_per_second`
7. `tls_packets`
8. `dns_packets`
9. `tcp_retransmissions`
10. `tcp_resets`
11. `tls_alert_count`

Missing feature columns are supplied with zero values; non-numeric and infinite values are normalized before inference. **The feature names and their order form part of the model contract** and must remain consistent during training and inference.

## TRAINING, INFERENCE & ANOMALY EXPLANATION

- **Baseline training:** representative flow records are assembled and used to fit the Isolation Forest pipeline.
- **Baseline persistence:** the trained pipeline, feature schema, training-flow count and reference statistics are stored in a local Joblib artifact.
- **Inference:** incoming flow records are transformed using the same 11-feature schema and passed to the compatible trained model.
- **Anomaly scoring:** the implementation reports the negative Isolation Forest decision-function value. A higher returned score indicates a more anomalous result; it is **not** an attack probability or calibrated security-risk score.
- **Explainability support:** detected outliers include feature values and deviations outside observed reference ranges where available.
- **Fallback behaviour:** if no compatible baseline exists, exploratory within-capture analysis can be performed and is explicitly identified as exploratory.

> **SECURITY INTERPRETATION:** An anomaly is a statistical signal that requires investigation. It is not, by itself, proof of malicious activity or system compromise.

---

# COMPANION APPLICATION & PROJECT OWNERSHIP

**INTEGRATION PROJECT — BUILT BY HARSHMER SINGH KHERA**

The companion project is the **full SecureHTTPScope Android application**, built by MY TEAM MEMBER **Harsimrat Singh Khehra**. The Android application uses the Isolation Forest ML implementation in this repository as its machine-learning anomaly-detection engine.

**[OPEN THE COMPANION SECUREHTTPSCOPE PROJECT](https://github.com/harsimrats-khehra/SecureHTTPScope_0.1)**

> **REPOSITORY VISIBILITY:** The companion project is currently private. This link is provided for project attribution and reference. Public access is expected to be enabled later by its owner.

**INTEGRATION STATEMENT:** The ML model documented above is used in the full SecureHTTPScope Android application. This repository contains the ML implementation; Harshmer's companion repository contains the Android application that integrates and uses it. The two repositories are separate parts of the same project. Changes to the feature order, model artifact structure, function interfaces or inference response fields must therefore be coordinated and compatibility-tested before integration.

---

## REQUIREMENTS

- macOS, Linux or Windows
- Python 3.10+
- Wireshark/TShark installed and available as `tshark` on PATH
- Python dependencies listed in `requirements.txt`

On macOS, install Wireshark with:

```bash
brew install --cask wireshark
```

## INSTALLATION

```bash
git clone https://github.com/prabhtheone/httpscope.git
cd httpscope

python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## RUN THE APPLICATION

```bash
source .venv/bin/activate
streamlit run app.py
```

## TRAIN A LOCAL ML BASELINE

Upload representative, known-good PCAP/PCAPNG captures through the dashboard and use the baseline-training workflow. The generated model artifact is stored locally under `models/`.

Use captures representative of the environment you intend to monitor. Baseline quality depends on the quality and provenance of the training data.

## TESTING

Run the available automated tests with:

```bash
pytest -q
```

Test results should be reported from the current checkout and environment; no fixed pass count is claimed in this README.

## SECURITY VISIBILITY & LIMITATIONS

- TLS 1.2 handshake metadata and some certificate details may be visible in passive captures.
- TLS 1.3 encrypts most handshake messages after ServerHello; certificate details may not be visible without session secrets.
- QUIC uses TLS 1.3. Some metadata is observable, but not every handshake detail is available to a passive observer.
- A passive PCAP cannot independently validate certificates against current trust stores, revocation services or live server configuration.
- SNI may be absent because of Encrypted ClientHello (ECH), capture timing or protocol visibility.
- Packet metadata and anomaly scores are investigative evidence, not proof of compromise.

## REPORTING

The dashboard supports exporting assessment summaries in JSON, CSV and PDF formats.

---

**SECUREHTTPSCOPE — OBSERVE. ANALYZE. DETECT. INVESTIGATE.**

Repository: [github.com/prabhtheone/httpscope](https://github.com/prabhtheone/httpscope)
