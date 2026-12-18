# HTTPScope

# **THE ML ENGINE POWERING SECUREHTTPSCOPE**

**The machine-learning engine integrated into the SecureHTTPScope application is maintained in this repository.** It provides flow-level anomaly detection using an Isolation Forest model and an 11-feature traffic representation.

**INTEGRATION PROJECT — BUILT BY HARSHMER SINGH KHERA**

The application integration and project work are maintained by **Harshmer Singh Khera** in the following repository:

**[SecureHTTPScope_0.1 — Harshmer Singh Khera](https://github.com/harsimrats-khehra/SecureHTTPScope_0.1)**

> **Repository visibility:** The integration repository is currently private. The link is included for project attribution and will be accessible publicly when its owner makes it public.

---

## Project Overview

HTTPScope passively analyzes PCAP/PCAPNG files and authorized local captures. It does not decrypt HTTPS payloads or perform active attacks.

## Machine-Learning Capabilities

- **Isolation Forest anomaly detection** for identifying unusual flow-level traffic patterns.
- **11-dimensional feature input** covering packet and byte volume, duration, traffic rates, TLS/DNS activity, TCP retransmissions/resets, and TLS alerts.
- **Baseline training** from representative known-good traffic captures.
- **Exploratory analysis** when a compatible trained baseline is unavailable.
- **Anomaly explanations** using observed feature ranges alongside model scores.

**Important:** An anomaly score is a statistical signal, not an attack probability, calibrated risk score, or proof of malicious activity.

## Requirements

- macOS, Linux, or Windows
- Python 3.10+
- Wireshark/TShark installed and available as `tshark` on PATH
- On macOS, install Wireshark with `brew install --cask wireshark` or install the official Wireshark package.

## Install

```bash
cd httpscope
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Run

```bash
source .venv/bin/activate
streamlit run app.py
```

## Live Capture

Choose an interface in the sidebar and press Start capture. Capture only traffic on networks/devices you own or are authorized to monitor. Stop capture to analyze the resulting PCAPNG.

On macOS/Linux, packet capture may require elevated capture permissions. Prefer configuring Wireshark's supported capture permissions rather than running the entire dashboard as root.

## AI Baseline

Upload one or more representative, known-good PCAP/PCAPNG files in the sidebar and train a baseline. The baseline is stored locally in `models/`. Use captures from the environment you intend to monitor. The model reports statistical deviations; it does not prove malicious activity.

Without a trained baseline, HTTPScope can run an exploratory within-capture outlier analysis when there are enough flows. Such results are explicitly marked as exploratory.

## What Can and Cannot Be Observed

- TLS 1.2 handshakes and some certificate details may be visible in a passive capture.
- TLS 1.3 encrypts most handshake messages after ServerHello. Certificate details may not be visible without session secrets.
- QUIC uses TLS 1.3; some metadata is observable, but not all handshake details.
- A passive PCAP cannot independently validate a certificate against current trust stores, revocation services, or server configuration.
- SNI may be absent due to Encrypted ClientHello (ECH), capture timing, or protocol visibility.
- Packet metadata and anomaly scores are evidence for investigation, not proof of compromise.

## Reports

Export JSON, CSV, and PDF assessment summaries from the dashboard.
