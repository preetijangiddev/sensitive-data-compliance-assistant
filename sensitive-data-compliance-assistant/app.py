"""
app.py
Sensitive Data Detection & Compliance Assistant — Streamlit UI

Run with:
    streamlit run app.py
"""

import streamlit as st
import pandas as pd

from utils.file_parser import extract_text
from utils.audit_log import log_event, read_log
from detector import detect_sensitive_data, redact_text
from risk import compute_risk
from summarizer import generate_summary, answer_question

st.set_page_config(page_title="Sensitive Data & Compliance Assistant", page_icon="🛡️", layout="wide")

RISK_COLORS = {"Low Risk": "🟢", "Medium Risk": "🟡", "High Risk": "🔴"}

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
if "chat_history" not in st.session_state:
    st.session_state.chat_history = []
if "doc" not in st.session_state:
    st.session_state.doc = None  # dict: filename, text, detected, risk, summary

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ Compliance Assistant")
    st.caption("Sensitive Data Detection & Compliance Assistant")
    st.markdown("---")
    uploaded_file = st.file_uploader("Upload a document", type=["pdf", "txt", "csv"])
    st.markdown("---")
    st.subheader("Options")
    show_redacted = st.checkbox("Show redacted view", value=False)
    st.markdown("---")
    with st.expander("📜 Audit Log"):
        rows = read_log()
        if len(rows) > 1:
            st.dataframe(pd.DataFrame(rows[1:], columns=rows[0]), use_container_width=True, height=200)
        else:
            st.caption("No events logged yet.")

# ---------------------------------------------------------------------------
# Process upload
# ---------------------------------------------------------------------------
if uploaded_file is not None:
    is_new = st.session_state.doc is None or st.session_state.doc["filename"] != uploaded_file.name
    if is_new:
        with st.spinner("Extracting text and scanning for sensitive data..."):
            file_bytes = uploaded_file.read()
            text = extract_text(uploaded_file.name, file_bytes)
            detected = detect_sensitive_data(text)
            risk = compute_risk(detected)
            summary = generate_summary(text, detected, risk)

            st.session_state.doc = {
                "filename": uploaded_file.name,
                "text": text,
                "detected": detected,
                "risk": risk,
                "summary": summary,
            }
            st.session_state.chat_history = []
            log_event("SCAN", uploaded_file.name, f"risk={risk['risk_level']}, score={risk['total_score']}")

# ---------------------------------------------------------------------------
# Main area
# ---------------------------------------------------------------------------
st.title("Sensitive Data Detection & Compliance Assistant")

if st.session_state.doc is None:
    st.info("👈 Upload a PDF, TXT, or CSV file from the sidebar to get started.")
    st.markdown(
        "**This tool detects:** Aadhaar numbers, PAN numbers, emails, phone numbers, "
        "credit card numbers, bank/IFSC details, API keys & passwords, employee IDs, "
        "and confidential business keywords — then classifies overall document risk "
        "and lets you ask questions about the findings."
    )
else:
    doc = st.session_state.doc
    risk = doc["risk"]

    # --- Top metrics row ---
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("File", doc["filename"])
    col2.metric("Risk Level", f"{RISK_COLORS.get(risk['risk_level'], '')} {risk['risk_level']}")
    col3.metric("Risk Score", risk["total_score"])
    col4.metric("Categories Found", len(doc["detected"]))

    tab1, tab2, tab3, tab4 = st.tabs(["🔍 Detected Data", "📋 Compliance Summary", "💬 Ask Questions", "📄 Document View"])

    # --- Tab 1: Detected data table ---
    with tab1:
        if not doc["detected"]:
            st.success("No sensitive data patterns detected in this document.")
        else:
            for label, values in doc["detected"].items():
                with st.expander(f"{label}  ·  {len(values)} instance(s)  ·  score {risk['per_entity_score'][label]}"):
                    for v in values:
                        st.code(v, language=None)

            chart_df = pd.DataFrame(
                [(label, len(values)) for label, values in doc["detected"].items()],
                columns=["Category", "Count"],
            ).set_index("Category")
            st.bar_chart(chart_df)

    # --- Tab 2: Compliance summary ---
    with tab2:
        st.markdown(doc["summary"])

    # --- Tab 3: Q&A ---
    with tab3:
        st.caption("Ask about the uploaded document, e.g. \"What sensitive data exists?\", "
                    "\"How many email addresses are present?\", \"Summarize this document.\"")

        for role, msg in st.session_state.chat_history:
            with st.chat_message(role):
                st.markdown(msg)

        question = st.chat_input("Ask a question about this document...")
        if question:
            st.session_state.chat_history.append(("user", question))
            with st.chat_message("user"):
                st.markdown(question)
            with st.chat_message("assistant"):
                with st.spinner("Thinking..."):
                    answer = answer_question(question, doc["text"], doc["detected"], risk)
                st.markdown(answer)
            st.session_state.chat_history.append(("assistant", answer))
            log_event("QUESTION", doc["filename"], question)

    # --- Tab 4: Document / redacted view ---
    with tab4:
        if show_redacted:
            st.text_area("Redacted document", redact_text(doc["text"], doc["detected"]), height=400)
        else:
            st.text_area("Original extracted text", doc["text"], height=400)
