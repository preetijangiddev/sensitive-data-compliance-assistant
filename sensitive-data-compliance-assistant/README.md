# Sensitive Data Detection & Compliance Assistant

An AI-powered Streamlit application that scans uploaded documents (PDF / TXT / CSV) for
sensitive and confidential information, classifies the document's risk level, generates a
compliance/security summary, and lets users ask natural-language questions about the findings.

---

## Features

| Requirement | Status |
|---|---|
| Upload PDF / TXT / CSV | ✅ |
| Detect Aadhaar, PAN, Email, Phone, Credit Card, Bank/IFSC, API Keys/Passwords, Employee IDs, Confidential keywords | ✅ |
| Risk classification (Low / Medium / High) | ✅ |
| AI-generated compliance summary (observations, risks, remediation) | ✅ |
| Free-form Q&A over the document | ✅ |
| Data masking / redaction (bonus) | ✅ |
| Audit logging (bonus) | ✅ |
| Dockerization (bonus) | ✅ |
| RAG-style grounded Q&A (bonus) | ✅ (single-document, in-context) |
| OCR / scanned-PDF support | ⏳ Not implemented (see Future Improvements) |
| Multi-document support | ⏳ Not implemented (see Future Improvements) |

---

## Architecture Overview

```
                 ┌───────────────────┐
                 │   Streamlit UI     │  app.py
                 │ (upload, tabs,     │
                 │  chat, redaction)  │
                 └─────────┬─────────┘
                           │
             ┌─────────────┼──────────────┐
             ▼             ▼              ▼
   utils/file_parser.py  detector.py    risk.py
   (PDF/TXT/CSV → text)  (regex + Luhn  (weighted
                          entity scan)   scoring →
                                         Low/Med/High)
             │             │              │
             └─────────────┼──────────────┘
                           ▼
                    summarizer.py
             (Claude API if key present,
              else rule-based fallback)
                           │
                           ▼
                 utils/audit_log.py
                (CSV audit trail of scans
                 & questions asked)
```

**Flow:**
1. User uploads a file → `utils/file_parser.py` extracts raw text (PyPDF for PDF, pandas for CSV,
   plain decode for TXT).
2. `detector.py` runs a library of regex patterns (plus a Luhn checksum for credit cards, and
   digit-count validation for phone numbers) to find sensitive entities.
3. `risk.py` applies per-entity-type weights (e.g. Aadhaar/API keys/passwords weigh more than an
   email address) with diminishing returns for repeated instances, and buckets the document into
   Low / Medium / High Risk.
4. `summarizer.py` generates the compliance summary and answers user questions. If
   `ANTHROPIC_API_KEY` is set, it calls the Claude API with the detection results + a truncated
   document excerpt as grounding context (a lightweight, single-document form of RAG — no vector
   store needed since the whole document comfortably fits in-context). If no key is set, a
   rule-based fallback generates a templated summary and answers common question patterns, so the
   app is fully usable without any paid API.
5. Every scan and question is appended to `logs/audit_log.csv` for traceability.

---

## AI / ML Approach Used

- **Entity detection**: Rule-based NLP via regular expressions, chosen over a trained NER model
  because most target entities (Aadhaar, PAN, credit cards, API keys, emails, phone numbers) have
  well-defined structural formats that regex + checksum validation (Luhn algorithm for card
  numbers) detects reliably and deterministically, with zero training data or GPU required —
  well-suited for a compliance tool where false negatives on structured PII are costly.
- **Risk scoring**: A transparent, explainable weighted-sum model rather than a black-box
  classifier — important in a compliance context where an auditor needs to see *why* a document
  was flagged High Risk.
- **Summarization & Q&A**: Generative LLM (Claude, `claude-sonnet-4-6`) grounded in the structured
  detection output plus the document text — this is where genuine language understanding adds
  value (turning structured findings into readable compliance prose, answering open-ended
  questions). This is a minimal single-document RAG pattern: instead of chunking + embedding +
  vector search, the whole document (truncated to ~12k characters) plus detection results are
  passed directly in the prompt context, which is sufficient at this document scale and keeps the
  system simple and dependency-light. A rule-based fallback path (keyword/intent matching)
  ensures the app degrades gracefully without an API key.

---

## Setup Instructions

### 1. Clone & install
```bash
git clone <your-repo-url>
cd sensitive-data-compliance-assistant
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. (Optional) Enable LLM-powered summaries & Q&A
```bash
export ANTHROPIC_API_KEY="sk-ant-..."   # Windows (PowerShell): $env:ANTHROPIC_API_KEY="sk-ant-..."
```
Without this variable, the app still runs fully using its rule-based summary/Q&A engine.

### 3. Run the app
```bash
streamlit run app.py
```
Then open the printed local URL (default `http://localhost:8501`) and upload a file from
`sample_data/sample_employee_record.txt` to try it immediately.

### 4. (Optional) Run with Docker
```bash
docker build -t compliance-assistant .
docker run -p 8501:8501 -e ANTHROPIC_API_KEY="sk-ant-..." compliance-assistant
```

---

## Project Structure

```
.
├── app.py                  # Streamlit UI
├── detector.py              # Regex-based sensitive data detection
├── risk.py                  # Weighted risk scoring & classification
├── summarizer.py             # LLM + rule-based summary/Q&A engine
├── utils/
│   ├── file_parser.py        # PDF / TXT / CSV → text extraction
│   └── audit_log.py          # CSV audit trail
├── sample_data/
│   └── sample_employee_record.txt   # Demo file with mock sensitive data
├── logs/                     # Audit log output (gitignored)
├── requirements.txt
├── Dockerfile
└── README.md
```

---

## Challenges Faced

- **False positives in regex detection**: A naive 12-digit pattern for Aadhaar numbers also
  matched plain bank account numbers. Resolved by requiring the standard `XXXX XXXX XXXX`
  spacing convention for Aadhaar and adding a Luhn checksum validation step for credit card
  candidates to filter out random 13–16 digit sequences (e.g. long invoice/order numbers).
- **Balancing LLM dependency vs. reliability**: A compliance tool shouldn't hard-fail if an API
  key isn't configured or a request times out. Solved by building a complete rule-based fallback
  path for both summary generation and Q&A, so every feature works offline/without a paid API,
  with LLM output layered on top when available.
- **Designing an explainable risk score**: Wanted the risk classification to be auditable rather
  than an opaque model output, so a transparent weighted-sum with visible per-entity contribution
  was used instead of a trained classifier.
- **Scanned/image-based PDFs**: `pypdf` cannot extract text from scanned/image-only PDFs. The app
  detects this case and returns a clear message rather than silently returning an empty result
  (OCR is listed as a future improvement).

---

## Future Improvements

- **OCR support** for scanned/image PDFs via `pytesseract` + `pdf2image`.
- **Multi-document support** with cross-document comparison and an aggregate risk dashboard.
- **True vector-store RAG** (FAISS/ChromaDB) for very large documents that exceed the LLM context
  window, with chunk-level citations in Q&A answers.
- **spaCy NER model** as a second detection pass to catch unstructured PII (e.g. names, addresses)
  that regex alone can't reliably identify.
- **Configurable/organization-specific detection rules** (e.g. custom regex for internal ID
  formats) via a settings panel.
- **Role-based access & authentication** before deployment in a real compliance workflow.
- **Deployment**: Streamlit Community Cloud / Docker on a cloud VM for a persistent public demo
  link.

---

## Working Prototype / Deployment

*Add your deployed link here after deploying (see below).*

**Quick deploy options:**
- **Streamlit Community Cloud** (free, fastest): push this repo to GitHub →
  [share.streamlit.io](https://share.streamlit.io) → "New app" → point at `app.py` → add
  `ANTHROPIC_API_KEY` under app secrets (optional) → Deploy.
- **Docker on any cloud VM**: use the included `Dockerfile` and run behind your platform's
  standard reverse proxy / port mapping.

---

## Security & Compliance Notes

- No document content is persisted to disk by default — text lives only in the Streamlit session.
- The audit log records *events* (filename, timestamp, question text) for traceability, not raw
  sensitive values.
- The redaction feature can be used to produce a shareable, masked copy of a document before
  wider internal distribution.
- This is a prototype for demonstration purposes and is not a certified DPDP/GDPR/PCI-DSS
  compliance tool — detected findings should be reviewed by a qualified compliance professional
  before acting on them in a regulated context.
