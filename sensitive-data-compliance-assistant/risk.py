"""
risk.py
Risk Classification Engine

Assigns a weighted score to each detected entity type and buckets the
overall document into Low / Medium / High risk. Weights reflect roughly
how damaging exposure of that data type would be (govt ID / financial /
credentials rank highest).
"""

ENTITY_WEIGHTS = {
    "Aadhaar Number": 10,
    "PAN Number": 8,
    "Credit Card Number": 10,
    "Bank Account Number": 9,
    "IFSC Code": 4,
    "API Key / Secret": 10,
    "Password": 10,
    "AWS-style Secret": 10,
    "Email Address": 2,
    "Phone Number": 3,
    "Employee ID": 2,
    "IP Address": 2,
    "Confidential Business Information": 6,
}

# Score thresholds for the final bucket
LOW_THRESHOLD = 10
MEDIUM_THRESHOLD = 25


def compute_risk(detected: dict) -> dict:
    """
    Given the detector's output dict, compute:
        - total_score
        - risk_level ("Low Risk" | "Medium Risk" | "High Risk")
        - per_entity_score breakdown
        - entity_counts
    """
    per_entity_score = {}
    entity_counts = {}
    total_score = 0

    for label, values in detected.items():
        weight = ENTITY_WEIGHTS.get(label, 3)
        count = len(values)
        # diminishing returns after the first 5 instances of the same type
        effective_count = count if count <= 5 else 5 + (count - 5) * 0.2
        score = round(weight * effective_count, 1)
        per_entity_score[label] = score
        entity_counts[label] = count
        total_score += score

    if total_score == 0:
        risk_level = "Low Risk"
    elif total_score <= LOW_THRESHOLD:
        risk_level = "Low Risk"
    elif total_score <= MEDIUM_THRESHOLD:
        risk_level = "Medium Risk"
    else:
        risk_level = "High Risk"

    return {
        "total_score": round(total_score, 1),
        "risk_level": risk_level,
        "per_entity_score": per_entity_score,
        "entity_counts": entity_counts,
    }
