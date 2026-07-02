"""
utils/audit_log.py
Lightweight audit trail (bonus feature). Every scan and Q&A interaction is
appended to logs/audit_log.csv so there's a record of what was processed
and when — useful for a "compliance" style tool.
"""

import csv
import os
from datetime import datetime

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
LOG_FILE = os.path.join(LOG_DIR, "audit_log.csv")


def _ensure_log_file():
    os.makedirs(LOG_DIR, exist_ok=True)
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["timestamp", "event_type", "filename", "detail"])


def log_event(event_type: str, filename: str, detail: str = ""):
    _ensure_log_file()
    with open(LOG_FILE, "a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([datetime.utcnow().isoformat(), event_type, filename, detail])


def read_log() -> list:
    _ensure_log_file()
    with open(LOG_FILE, "r", encoding="utf-8") as f:
        return list(csv.reader(f))
