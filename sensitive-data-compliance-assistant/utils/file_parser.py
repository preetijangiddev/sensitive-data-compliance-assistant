"""
utils/file_parser.py
Extracts raw text from uploaded PDF / TXT / CSV files.
"""

import io
import pandas as pd


def parse_txt(file_bytes: bytes) -> str:
    return file_bytes.decode("utf-8", errors="ignore")


def parse_csv(file_bytes: bytes) -> str:
    """Read CSV and flatten it into text so regex detectors can scan every
    cell, while keeping row context via a delimiter."""
    df = pd.read_csv(io.BytesIO(file_bytes), dtype=str, keep_default_na=False)
    lines = [", ".join(df.columns.astype(str))]
    for _, row in df.iterrows():
        lines.append(", ".join(row.astype(str).tolist()))
    return "\n".join(lines)


def parse_pdf(file_bytes: bytes) -> str:
    """Extract text from a PDF using pypdf. Falls back gracefully if a page
    has no extractable text (e.g. scanned image) — OCR bonus hook noted."""
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(file_bytes))
    text_chunks = []
    for page in reader.pages:
        extracted = page.extract_text() or ""
        text_chunks.append(extracted)
    text = "\n".join(text_chunks)

    if not text.strip():
        text = "[No extractable text found — this PDF may be a scanned " \
               "image. Enable OCR support to process it.]"
    return text


def extract_text(filename: str, file_bytes: bytes) -> str:
    """Dispatch to the correct parser based on file extension."""
    lower = filename.lower()
    if lower.endswith(".pdf"):
        return parse_pdf(file_bytes)
    elif lower.endswith(".csv"):
        return parse_csv(file_bytes)
    elif lower.endswith(".txt"):
        return parse_txt(file_bytes)
    else:
        raise ValueError(f"Unsupported file type: {filename}")
