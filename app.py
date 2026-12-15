import json
from pathlib import Path

import streamlit as st

from incident_engine import analyze_incident, customer_update

st.set_page_config(page_title="OpsPilot | Incident Triage Copilot", page_icon="🛰️", layout="wide")

st.title("🛰️ OpsPilot")
st.caption("AI-assisted incident triage for technical support and production operations")
st.info("Local-first demo: logs are analyzed in this app using transparent rules and local runbook retrieval. Treat findings as hypotheses, not confirmed root cause.")

with st.sidebar:
    st.header("About OpsPilot")
    st.write("A support-engineering workflow for turning raw production logs into an evidence-led triage report.")
    st.markdown("**Workflow**")
    st.markdown("1. Submit sanitized logs\n2. Analyze signals\n3. Review suggested priority\n4. Open matched runbooks\n5. Share a reviewed incident update")
    st.warning("Never upload secrets, tokens, personal data, or confidential production logs.")

left, right = st.columns([1.15, 0.85], gap="large")
with left:
    st.subheader("Incident input")
    uploaded = st.file_uploader("Upload a log file", type=["log", "txt"])
    default_logs = ""
    if uploaded:
        try:
            default_logs = uploaded.getvalue().decode("utf-8", errors="replace")
        except Exception:
            default_logs = ""
    sample_choice = st.selectbox("Or load a sample scenario", ["Choose a sample", "Payment API timeout", "Database connection issue", "Webhook delivery failure"])
    sample_map = {
        "Payment API timeout": "sample_data/payment_api_timeout.log",
        "Database connection issue": "sample_data/database_connection.log",
        "Webhook delivery failure": "sample_data/webhook_failure.log",
    }
    if sample_choice in sample_map:
        default_logs = Path(sample_map[sample_choice]).read_text(encoding="utf-8")
    logs = st.text_area("Paste logs", value=default_logs, height=280, placeholder="Paste sanitized application, API gateway, or integration logs here...")
    analyze = st.button("Analyze incident", type="primary", use_container_width=True)

with right:
    st.subheader("What OpsPilot checks")
    st.markdown("- HTTP 5xx and gateway failures\n- Timeouts and latency clues\n- Database connectivity signals\n- Webhook delivery failures\n- Authentication and authorization errors\n- Rate limiting and payment-path signals")
    st.caption("Severity is a rules-based suggestion. Production severity must also consider customer impact, scope, business criticality, and service SLAs.")

if analyze:
    if not logs.strip():
        st.error("Add a log file or paste log content before running analysis.")
    else:
        report = analyze_incident(logs)
        st.session_state["report"] = report
        st.session_state["logs"] = logs

if "report" in st.session_state:
    report = st.session_state["report"]
    st.divider()
    st.subheader("Incident analysis")
    a, b, c, d = st.columns(4)
    a.metric("Suggested priority", report["priority"])
    b.metric("Log lines", report["log_line_count"])
    c.metric("Signals detected", len(report["detected_categories"]))
    d.metric("HTTP status codes", ", ".join(report["http_status_codes"]) or "—")
    st.write(report["priority_rationale"])
    tab1, tab2, tab3, tab4 = st.tabs(["Diagnosis", "Evidence", "Runbooks", "Customer update"])
    with tab1:
        st.markdown("**Incident summary**")
        st.write(report["incident_summary"])
        st.markdown("**Detected categories**")
        st.write(", ".join(report["detected_categories"]) or "No recognized categories")
        st.markdown("**Potential causes — validate before concluding**")
        for cause in report["likely_causes"]:
            st.write(f"• {cause}")
        st.markdown("**Recommended investigation**")
        for check in report["recommended_checks"]:
            st.write(f"• {check}")
        if report["request_ids"]:
            st.markdown("**Correlation / request IDs**")
            st.code(", ".join(report["request_ids"]))
    with tab2:
        if report["evidence"]:
            for item in report["evidence"]:
                st.markdown(f"**{item['category']}**")
                st.code(item["line"])
        else:
            st.write("No matching evidence lines were found.")
        with st.expander("Show submitted logs"):
            st.code(st.session_state["logs"])
    with tab3:
        if report["runbooks"]:
            for item in report["runbooks"]:
                st.markdown(f"**{item['name']}** — similarity {item['score']:.3f}")
                path = Path(item["path"])
                if path.exists():
                    st.markdown(path.read_text(encoding="utf-8"))
        else:
            st.write("No runbook matched strongly. Add domain-specific runbooks to improve retrieval.")
    with tab4:
        draft = customer_update(report)
        st.text_area("Draft customer update — review before sending", value=draft, height=150)
    st.download_button("Download incident report (JSON)", data=json.dumps(report, indent=2), file_name="opspilot-incident-report.json", mime="application/json")
else:
    st.divider()
    st.subheader("Try a sample incident")
    st.write("Choose one of the sample scenarios above, then select **Analyze incident** to see the workflow.")
