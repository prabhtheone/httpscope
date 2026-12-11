import json
import time
from pathlib import Path
import pandas as pd
import streamlit as st
from config import CAPTURE_DIR, MAX_UPLOAD_MB
from httpscope.tshark import interfaces, version
from httpscope.capture import start_capture, new_capture_path
from httpscope.parser import parse_capture
from httpscope.assessment import assess
from httpscope.ml import analyze as ml_analyze, train_baseline
from httpscope.report import pdf_report

st.set_page_config(page_title="HTTPScope", page_icon="🛡️", layout="wide")
st.markdown("""
<style>
.stApp {background:#080d18;color:#e8eef9}
.block-container {padding-top:1.5rem;max-width:1500px}
[data-testid="stMetric"] {background:#111b2d;border:1px solid #253650;padding:16px;border-radius:14px}
.scope-card {background:#111b2d;border:1px solid #253650;border-radius:14px;padding:18px}
.small-muted {color:#94a3b8;font-size:0.85rem}
</style>
""", unsafe_allow_html=True)

if "capture_process" not in st.session_state:
    st.session_state.capture_process = None
if "capture_path" not in st.session_state:
    st.session_state.capture_path = None
if "result" not in st.session_state:
    st.session_state.result = None

st.title("🛡️ HTTPScope")
st.caption("AI-Assisted Security Posture Assessment of HTTPS Traffic")
st.warning("Passive analysis only. Analyze traffic you own or are authorized to monitor. HTTPScope does not decrypt application payloads or prove that an observed anomaly is an attack.")

with st.sidebar:
    st.header("Traffic acquisition")
    try:
        st.caption(version())
        ifaces = interfaces()
    except Exception as e:
        ifaces = []
        st.error(str(e))
    selected_interface = st.selectbox("Capture interface", ifaces, disabled=not ifaces)
    running = st.session_state.capture_process is not None and st.session_state.capture_process.poll() is None
    if not running:
        if st.button("▶ Start passive capture", use_container_width=True, disabled=not bool(ifaces)):
            path = new_capture_path(CAPTURE_DIR)
            try:
                st.session_state.capture_process = start_capture(selected_interface, path)
                st.session_state.capture_path = path
                st.success(f"Capturing to {path.name}")
                st.rerun()
            except Exception as e:
                st.error(f"Capture could not start: {e}")
    else:
        st.success("Capture is running")
        if st.button("■ Stop capture", type="primary", use_container_width=True):
            proc = st.session_state.capture_process
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except Exception:
                proc.kill()
            st.session_state.capture_process = None
            st.success("Capture stopped. Select the saved capture below to analyze it.")
            st.rerun()
    st.divider()
    st.header("AI baseline")
    baseline_files = st.file_uploader("Known-good baseline PCAP/PCAPNG files", type=["pcap","pcapng"], accept_multiple_files=True, key="baseline_upload")
    if st.button("Train local baseline", use_container_width=True, disabled=not baseline_files):
        with st.spinner("Parsing baseline captures and training IsolationForest..."):
            try:
                parsed = []
                for f in baseline_files:
                    tmp = CAPTURE_DIR / f"baseline_{Path(f.name).name}"
                    tmp.write_bytes(f.getvalue())
                    parsed.append(parse_capture(tmp))
                    tmp.unlink(missing_ok=True)
                count = train_baseline(parsed)
                st.success(f"Baseline trained on {count} flows.")
            except Exception as e:
                st.error(f"Baseline training failed: {e}")

st.subheader("Analyze network traffic")
uploaded = st.file_uploader("Upload PCAP or PCAPNG", type=["pcap","pcapng"], help=f"Maximum upload size: {MAX_UPLOAD_MB} MB")
capture_path = st.session_state.capture_path
if capture_path and Path(capture_path).exists():
    st.info(f"Latest local capture: {Path(capture_path).name}")
    use_capture = st.button("Analyze latest live capture")
else:
    use_capture = False

if st.button("Run security assessment", type="primary", disabled=not uploaded and not use_capture):
    try:
        with st.spinner("Dissecting packets and assessing HTTPS posture..."):
            if use_capture:
                source = Path(capture_path)
            else:
                if len(uploaded.getvalue()) > MAX_UPLOAD_MB * 1024 * 1024:
                    raise ValueError(f"File exceeds {MAX_UPLOAD_MB} MB limit.")
                source = CAPTURE_DIR / Path(uploaded.name).name
                source.write_bytes(uploaded.getvalue())
            parsed = parse_capture(source)
            assessment = assess(parsed)
            ml = ml_analyze(parsed["flows"])
            st.session_state.result = {
                "filename": source.name, "summary": parsed["summary"],
                "assessment": assessment, "ml": ml,
                "flows": parsed["flows"], "packets": parsed["packets"],
                "tls_events": parsed["tls_events"], "dns_queries": parsed["dns_queries"],
            }
    except Exception as e:
        st.error(f"Assessment failed: {e}")

result = st.session_state.result
if result:
    st.divider()
    st.subheader("Assessment overview")
    s = result["summary"]
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Packets", f"{s['packet_count']:,}")
    c2.metric("Flows", f"{s['flow_count']:,}")
    c3.metric("TLS events", f"{s['tls_event_count']:,}")
    c4.metric("DNS names", f"{s['dns_query_count']:,}")
    findings = result["assessment"]["findings"]
    severity_counts = {sev: sum(f["severity"] == sev for f in findings) for sev in ["Critical","High","Medium","Low","Info"]}
    st.subheader("Security posture findings")
    risk_col, posture_col = st.columns([1, 3])
    risk_col.metric("Rule-based risk score", f"{result['assessment']['risk_score']}/100")
    posture_col.metric("Observed posture", result['assessment']['posture'])
    mcols = st.columns(5)
    for col, sev in zip(mcols, severity_counts):
        col.metric(sev, severity_counts[sev])
    if findings:
        for f in findings:
            with st.expander(f"{f['severity']} · {f['id']} · {f['title']}", expanded=f["severity"] in ("Critical","High")):
                st.write("**Evidence:**", f["evidence"])
                st.write("**Recommendation:**", f["recommendation"])
                st.caption(f"Confidence: {f['confidence']} · Source: {f['source']}")
    else:
        st.success("No configured rule findings were triggered. This is not proof that the traffic is secure.")
    st.subheader("Observed TLS / PKI metadata")
    obs = result["assessment"]["observed"]
    st.json(obs)
    st.subheader("AI behavioural analysis")
    ml = result["ml"]
    st.info(ml.get("note", ml.get("message", "ML analysis unavailable.")))
    if ml.get("status") == "complete":
        st.metric("Flagged anomalous flows", ml["anomaly_count"])
        if ml["anomalies"]:
            st.dataframe(pd.DataFrame(ml["anomalies"]), use_container_width=True)
    st.subheader("Traffic flows")
    if result["flows"]:
        st.dataframe(pd.DataFrame(result["flows"]), use_container_width=True)
    st.subheader("DNS queries")
    st.write(result["dns_queries"] or "No DNS query names observed.")
    st.subheader("Packet metadata")
    st.dataframe(pd.DataFrame(result["packets"]).head(2000), use_container_width=True)
    st.subheader("Export assessment")
    st.download_button("Download JSON report", json.dumps(result, indent=2, default=str), file_name="httpscope_assessment.json", mime="application/json")
    st.download_button("Download flows CSV", pd.DataFrame(result["flows"]).to_csv(index=False), file_name="httpscope_flows.csv", mime="text/csv")
    st.download_button("Download findings CSV", pd.DataFrame(findings).to_csv(index=False), file_name="httpscope_findings.csv", mime="text/csv")
    st.download_button("Download PDF report", pdf_report(result), file_name="httpscope_assessment.pdf", mime="application/pdf")
else:
    st.markdown('<div class="scope-card"><h3>Ready for traffic analysis</h3><p class="small-muted">Upload a capture or start an authorized passive capture. HTTPScope will extract observable metadata, assess configured security indicators and provide evidence-based findings.</p></div>', unsafe_allow_html=True)
