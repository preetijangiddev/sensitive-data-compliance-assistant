"""
summarizer.py
AI-Generated Summary + Question Answering

Two modes:
  1. LLM mode (preferred) — if an ANTHROPIC_API_KEY is set, we call the
     Claude API to generate a natural-language compliance summary and to
     answer free-form user questions grounded in the document + detection
     results (a simple, single-document RAG: the detected-entity table and
     a truncated version of the source text are passed directly as
     context, since a single document easily fits in-context; no vector
     store is needed at this scale).
  2. Rule-based fallback mode — if no API key is configured, the app still
     works end-to-end using templated summaries and keyword-matched
     answers, so the tool has zero hard dependency on a paid API.

Set the ANTHROPIC_API_KEY environment variable to enable LLM mode.
"""

import os
import json

MODEL = "claude-sonnet-4-6"
MAX_CONTEXT_CHARS = 12000  # keep prompt small/cheap; document is truncated


def _llm_available() -> bool:
    return bool(os.environ.get("ANTHROPIC_API_KEY"))


def _call_claude(system: str, user: str) -> str:
    """Thin wrapper around the Anthropic Messages API."""
    import anthropic

    client = anthropic.Anthropic(api_key=os.environ["ANTHROPIC_API_KEY"])
    response = client.messages.create(
        model=MODEL,
        max_tokens=1000,
        system=system,
        messages=[{"role": "user", "content": user}],
    )
    return "".join(block.text for block in response.content if block.type == "text")


# ---------------------------------------------------------------------------
# Summary generation
# ---------------------------------------------------------------------------

def generate_summary(text: str, detected: dict, risk: dict) -> str:
    if _llm_available():
        try:
            return _generate_summary_llm(text, detected, risk)
        except Exception as e:
            return _generate_summary_rule_based(detected, risk) + \
                f"\n\n_(LLM summary unavailable, showing rule-based summary. Error: {e})_"
    return _generate_summary_rule_based(detected, risk)


def _generate_summary_llm(text: str, detected: dict, risk: dict) -> str:
    system = (
        "You are a data privacy and compliance analyst. You are given the "
        "detected sensitive-data findings for a document and a risk score. "
        "Write a concise compliance/security summary with three sections: "
        "'Compliance Observations', 'Security Risks', and 'Suggested "
        "Remediation Steps'. Be specific but do not invent data that was "
        "not detected. Use markdown headings and bullet points."
    )
    user = (
        f"Detected sensitive entities:\n{json.dumps(detected, indent=2)}\n\n"
        f"Risk assessment:\n{json.dumps(risk, indent=2)}\n\n"
        f"Document excerpt (truncated):\n{text[:MAX_CONTEXT_CHARS]}"
    )
    return _call_claude(system, user)


def _generate_summary_rule_based(detected: dict, risk: dict) -> str:
    if not detected:
        return (
            "### Compliance Observations\n"
            "- No sensitive or confidential data patterns were detected in this document.\n\n"
            "### Security Risks\n"
            "- None identified based on current detection rules.\n\n"
            "### Suggested Remediation Steps\n"
            "- No action required. Re-scan if the document is updated."
        )

    entity_lines = "\n".join(
        f"- **{label}**: {len(values)} instance(s) found" for label, values in detected.items()
    )
    remediation_map = {
        "Aadhaar Number": "Mask/redact Aadhaar numbers; avoid storing them in plain text.",
        "PAN Number": "Restrict access to PAN data; encrypt at rest.",
        "Credit Card Number": "Never store raw card numbers — tokenize via a PCI-DSS compliant vault.",
        "Bank Account Number": "Encrypt bank details and limit access to authorized finance staff.",
        "IFSC Code": "Low sensitivity alone, but review alongside account numbers.",
        "API Key / Secret": "Rotate exposed keys immediately and move secrets to a secure vault (e.g. env vars, secret manager).",
        "Password": "Rotate exposed credentials immediately; never store passwords in plain text.",
        "AWS-style Secret": "Revoke and rotate the AWS credentials immediately; audit recent account activity.",
        "Email Address": "Mask emails in shared/public copies; verify recipient consent for processing.",
        "Phone Number": "Mask phone numbers in shared/public copies.",
        "Employee ID": "Restrict internal ID exposure to HR/authorized systems.",
        "IP Address": "Review whether internal network topology is unintentionally exposed.",
        "Confidential Business Information": "Apply an internal classification label and restrict distribution.",
    }
    remediation_lines = "\n".join(
        f"- {remediation_map.get(label, 'Review and restrict access to this data.')}"
        for label in detected.keys()
    )

    return (
        "### Compliance Observations\n"
        f"- This document was classified as **{risk['risk_level']}** (score: {risk['total_score']}).\n"
        f"{entity_lines}\n\n"
        "### Security Risks\n"
        "- Presence of the above data types increases exposure risk if the document "
        "is shared, leaked, or accessed without authorization.\n"
        "- Structured personal identifiers (Aadhaar/PAN) and financial data carry regulatory "
        "obligations (e.g. India's DPDP Act, PCI-DSS for card data).\n\n"
        "### Suggested Remediation Steps\n"
        f"{remediation_lines}\n"
        "- Apply role-based access control and encryption at rest/in transit.\n"
        "- Consider redacting this document before wider distribution (see 'Redacted View')."
    )


# ---------------------------------------------------------------------------
# Question Answering
# ---------------------------------------------------------------------------

def answer_question(question: str, text: str, detected: dict, risk: dict) -> str:
    if _llm_available():
        try:
            return _answer_question_llm(question, text, detected, risk)
        except Exception as e:
            return _answer_question_rule_based(question, detected, risk) + \
                f"\n\n_(LLM answer unavailable, showing rule-based answer. Error: {e})_"
    return _answer_question_rule_based(question, detected, risk)


def _answer_question_llm(question: str, text: str, detected: dict, risk: dict) -> str:
    system = (
        "You are a compliance assistant answering questions about ONE uploaded "
        "document. Ground every answer strictly in the provided detection "
        "results and document excerpt. If the answer isn't derivable from "
        "them, say so rather than guessing. Be concise."
    )
    user = (
        f"Question: {question}\n\n"
        f"Detected sensitive entities:\n{json.dumps(detected, indent=2)}\n\n"
        f"Risk assessment:\n{json.dumps(risk, indent=2)}\n\n"
        f"Document excerpt (truncated):\n{text[:MAX_CONTEXT_CHARS]}"
    )
    return _call_claude(system, user)


def _answer_question_rule_based(question: str, detected: dict, risk: dict) -> str:
    q = question.lower()

    if "summariz" in q or "summary" in q:
        total = sum(len(v) for v in detected.values())
        return (
            f"This document contains {total} sensitive data instance(s) across "
            f"{len(detected)} categor(y/ies), giving it a **{risk['risk_level']}** "
            f"classification (score {risk['total_score']})."
        )

    if "how many" in q or "count" in q:
        for label in detected:
            if label.lower().split()[0] in q:
                return f"There are **{len(detected[label])}** instance(s) of {label} in this document."
        # generic total
        if "sensitive" in q or "total" in q:
            total = sum(len(v) for v in detected.values())
            return f"There are **{total}** total sensitive data instances detected across all categories."
        return "I couldn't match that to a specific detected category. Try asking, e.g., 'How many email addresses are present?'"

    if "risk" in q or "compliance" in q:
        return (
            f"This document is classified as **{risk['risk_level']}** "
            f"(score: {risk['total_score']}). Highest contributing categories: "
            + ", ".join(sorted(risk["per_entity_score"], key=risk["per_entity_score"].get, reverse=True)[:3])
            if risk["per_entity_score"] else
            f"This document is classified as **{risk['risk_level']}** with no sensitive data detected."
        )

    if "what sensitive" in q or "what data" in q or "which data" in q or "exist" in q:
        if not detected:
            return "No sensitive data was detected in this document."
        lines = "\n".join(f"- **{label}**: {len(values)} instance(s)" for label, values in detected.items())
        return f"The following sensitive data types were found:\n{lines}"

    return (
        "I can answer questions about detected sensitive data, counts, risk "
        "level, and compliance summary (e.g. 'What sensitive data exists?', "
        "'How many email addresses are present?', 'Summarize this document', "
        "'What compliance risks are identified?'). For open-ended questions, "
        "set an ANTHROPIC_API_KEY to enable full LLM-powered Q&A."
    )
