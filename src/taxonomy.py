#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Swiss Cheese Model Reporting Taxonomy & Empirical Form Completeness Evaluation.
Directly operationalizes Table 1 & Table 2 (Standardization, Ease of use) of Ebert et al. (2025).
"""

from typing import Dict, List

TAXONOMY_SPEC = {
    "CRITICAL_INCIDENT": {
        "label": "Sự cố nghiêm trọng — Critical Incident (Đã xảy ra thiệt hại)",
        "table1_group": "Threat Event -> Critical incident",
        "required_fields": ["has_title", "has_description", "has_impact"],
        "default_channel": "Đội CSIRT / Ứng cứu Sự cố",
        "base_priority": "P1",
    },
    "NONCRITICAL_NEAR_MISS": {
        "label": "Sự kiện suýt xảy ra — Near Miss / Marginal (Đã chặn hoặc tác động nhỏ)",
        "table1_group": "Threat Event -> Near miss / Marginal incident",
        "required_fields": ["has_title", "has_description"],
        "default_channel": "Đội SecOps / Blue Team",
        "base_priority": "P2",
    },
    "LATENT_VULNERABILITY": {
        "label": "Lỗ hổng tiềm ẩn — Vulnerability (Điểm yếu kỹ thuật / kiểm soát)",
        "table1_group": "Latent Factors -> Vulnerability",
        "required_fields": ["has_title", "has_description", "has_cve"],
        "default_channel": "Đội Quản lý Lỗ hổng (VulnMgmt)",
        "base_priority": "P2",
    },
    "PREDISPOSING_CONDITION": {
        "label": "Điều kiện tiền đề — Predisposing Condition (Lỗi quy trình / văn hóa)",
        "table1_group": "Latent Factors -> Predisposing condition",
        "required_fields": ["has_title", "has_description"],
        "default_channel": "Đội Quản trị Rủi ro & Tuân thủ (GRC)",
        "base_priority": "P3",
    },
}

# Baseline traditional bureaucratic form requires 10 rigid technical/identity fields
BASELINE_MANDATORY_FIELDS = [
    "has_title",
    "has_description",
    "has_date",
    "has_asset",
    "has_cve",
    "has_cvss",
    "has_actor",
    "has_source",
    "has_impact",
    "has_source_ip",
]


def evaluate_empirical_completion_rate(records: List[Dict]) -> Dict:
    """
    Measure completion rate EMPIRICALLY on real dataset records (no hardcoded rates!):
    - Baseline Form: requires all BASELINE_MANDATORY_FIELDS
    - Variant Guided Form: requires only category-specific minimal fields from TAXONOMY_SPEC
    """
    n = len(records)
    if n == 0:
        return {"total": 0, "baseline_completion_rate": 0.0, "variant_completion_rate": 0.0}

    baseline_complete = 0
    variant_complete = 0
    baseline_filled_counts = []
    variant_filled_counts = []

    for rec in records:
        flags = rec.get("raw_field_flags") or {}
        if all(bool(flags.get(f, False)) for f in BASELINE_MANDATORY_FIELDS):
            baseline_complete += 1
        baseline_filled_counts.append(sum(1 for f in BASELINE_MANDATORY_FIELDS if flags.get(f, False)))

        cat = rec.get("taxonomy_category", "NONCRITICAL_NEAR_MISS")
        req_fields = TAXONOMY_SPEC.get(cat, TAXONOMY_SPEC["NONCRITICAL_NEAR_MISS"])["required_fields"]
        if all(bool(flags.get(f, False)) for f in req_fields):
            variant_complete += 1
        variant_filled_counts.append(len(req_fields))

    return {
        "total_records_evaluated": n,
        "baseline_mandatory_field_count": len(BASELINE_MANDATORY_FIELDS),
        "baseline_completion_rate": round(baseline_complete / n, 4),
        "baseline_complete_count": baseline_complete,
        "variant_avg_mandatory_field_count": round(sum(variant_filled_counts) / n, 2),
        "variant_completion_rate": round(variant_complete / n, 4),
        "variant_complete_count": variant_complete,
        "completion_gain": round((variant_complete - baseline_complete) / n, 4),
    }


def validate_submission(mode: str, payload: Dict) -> Dict:
    """Validate an interactive Web/API form submission for Baseline vs Variant mode."""
    title = (payload.get("title") or "").strip()
    desc = (payload.get("description") or "").strip()
    cat = payload.get("taxonomy_category", "NONCRITICAL_NEAR_MISS")

    if mode == "baseline":
        required_keys = ["title", "description", "incident_date", "affected_asset", "source_ip", "reporter_name"]
        filled = sum(1 for k in required_keys if str(payload.get(k, "")).strip())
        is_complete = all(bool(str(payload.get(k, "")).strip()) for k in required_keys) and len(desc) >= 20
        return {"is_complete": is_complete, "fields_filled": filled, "required_count": len(required_keys)}

    # Variant guided form: low threshold, privacy-preserving
    base_ok = len(title) >= 5 and len(desc) >= 20 and cat in TAXONOMY_SPEC
    filled = int(bool(title)) + int(bool(desc)) + int(cat in TAXONOMY_SPEC)
    return {"is_complete": base_ok, "fields_filled": filled, "required_count": 3}
