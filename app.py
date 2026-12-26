#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DT126 Web Form, SQLite Persistence, Live De-duplication, Triage & Analytics App.
"""

import json
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, render_template, request

ROOT_DIR = Path(__file__).resolve().parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from src.config import ARTIFACTS_DIR, DEFAULT_SEED, PREPARED_DATA_PATH, SQLITE_DB_PATH
from src.db import (
    fetch_analytics_summary,
    fetch_recent_reports,
    init_db,
    insert_report_bundle,
    lookup_feedback_by_token_hash,
)
from src.deduplication import HybridSemanticDeduplicator
from src.feedback import build_feedback_event
from src.privacy import hash_tracking_token, issue_anonymous_tracking_token, minimize_submission_payload
from src.taxonomy import TAXONOMY_SPEC, validate_submission
from src.triage import MLTriageClassifier, assign_priority_and_channel

app = Flask(__name__, template_folder=str(ROOT_DIR / "templates"))
classifier = MLTriageClassifier(random_state=DEFAULT_SEED)
deduplicator = HybridSemanticDeduplicator(threshold=0.50, use_metadata=True)
_seeded_records = []


def bootstrap_system():
    init_db(SQLITE_DB_PATH)
    global _seeded_records
    if PREPARED_DATA_PATH.exists():
        payload = json.loads(PREPARED_DATA_PATH.read_text(encoding="utf-8"))
        records = payload.get("records", [])
        train_recs = [r for r in records if r.get("split") == "train"]
        if train_recs:
            classifier.train(train_recs)
            deduplicator.fit_vectorizer(train_recs)
        _seeded_records = records[:60]

        # Seed SQLite once if empty
        summary = fetch_analytics_summary(SQLITE_DB_PATH)
        if summary["total_reports"] == 0 and _seeded_records:
            dedup_out = deduplicator.fit_predict(_seeded_records)
            for rec, d in zip(_seeded_records, dedup_out):
                t0 = time.perf_counter()
                pred_cat = classifier.predict_one(rec) if classifier.classes_ else rec["taxonomy_category"]
                t_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                routing = assign_priority_and_channel(pred_cat, rec.get("severity", "MEDIUM"), d["is_duplicate"])
                _, tok_hash = issue_anonymous_tracking_token()
                fb = build_feedback_event(pred_cat, d["is_duplicate"], d["canonical_report_id"], rec.get("recommended_action", ""))
                insert_report_bundle(
                    SQLITE_DB_PATH,
                    report={
                        "report_id": rec["report_id"],
                        "tracking_token_hash": tok_hash,
                        "mode": "variant",
                        "source_dataset": rec["source_dataset"],
                        "taxonomy_category": rec["taxonomy_category"],
                        "severity": rec["severity"],
                        "title": rec["title"],
                        "description_minimized": rec["description"],
                        "cve_id": rec.get("cve_id"),
                        "cwe_id": rec.get("cwe_id"),
                        "vendor_product": rec.get("vendor_product"),
                        "threat_actor": rec.get("threat_actor"),
                        "threat_source": rec.get("threat_source"),
                        "adverse_impact": rec.get("adverse_impact"),
                        "pii_redacted_count": 0,
                        "is_complete": 1,
                        "form_fields_filled": 3,
                        "created_at": datetime.now(timezone.utc).isoformat(),
                    },
                    dedup={
                        "cluster_id": d["pred_cluster"],
                        "canonical_report_id": d["canonical_report_id"],
                        "is_duplicate": d["is_duplicate"],
                        "similarity_score": d["similarity_score"],
                        "method": d["method"],
                    },
                    triage={
                        "predicted_category": pred_cat,
                        "priority": routing["priority"],
                        "assigned_channel": routing["assigned_channel"],
                        "triage_latency_ms": t_ms,
                    },
                    feedback=fb,
                )


@app.route("/", methods=["GET"])
def home():
    summary = fetch_analytics_summary(SQLITE_DB_PATH)
    recent = fetch_recent_reports(SQLITE_DB_PATH, limit=30)
    exp_summary = None
    exp_file = ARTIFACTS_DIR / "experiment_summary.json"
    if exp_file.exists():
        exp_summary = json.loads(exp_file.read_text(encoding="utf-8"))
    return render_template(
        "index.html",
        taxonomy=TAXONOMY_SPEC,
        summary=summary,
        recent=recent,
        exp_summary=exp_summary,
    )


@app.route("/api/submit", methods=["POST"])
def api_submit():
    data = request.get_json(silent=True) or request.form.to_dict()
    mode = data.get("mode", "variant")
    val = validate_submission(mode, data)
    minimized = minimize_submission_payload(data) if mode == "variant" else {
        "title": (data.get("title") or "").strip(),
        "description_minimized": (data.get("description") or "").strip(),
        "pii_redacted_count": 0,
    }

    report_id = f"WEB-{uuid.uuid4().hex[:8].upper()}"
    cat = data.get("taxonomy_category", "NONCRITICAL_NEAR_MISS")
    sev = data.get("severity", "MEDIUM")

    t0 = time.perf_counter()
    existing = fetch_recent_reports(SQLITE_DB_PATH, limit=200)
    probe_list = [
        {
            "report_id": r["report_id"],
            "title": r["title"],
            "description": r["description_minimized"],
            "cwe_id": r.get("cwe_id"),
            "vendor_product": r.get("vendor_product"),
            "taxonomy_category": r["taxonomy_category"],
        }
        for r in existing
    ]
    probe_list.append({
        "report_id": report_id,
        "title": minimized["title"],
        "description": minimized["description_minimized"],
        "cwe_id": data.get("cwe_id"),
        "vendor_product": data.get("vendor_product"),
        "taxonomy_category": cat,
    })
    d_res = deduplicator.fit_predict(probe_list)[-1]
    pred_cat = classifier.predict_one({
        "title": minimized["title"],
        "description": minimized["description_minimized"],
        "threat_source": "",
    }) if classifier.classes_ else cat
    t_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    routing = assign_priority_and_channel(pred_cat, sev, d_res["is_duplicate"])
    raw_token, tok_hash = issue_anonymous_tracking_token()
    fb = build_feedback_event(pred_cat, d_res["is_duplicate"], d_res["canonical_report_id"])

    insert_report_bundle(
        SQLITE_DB_PATH,
        report={
            "report_id": report_id,
            "tracking_token_hash": tok_hash,
            "mode": mode,
            "source_dataset": "INTERACTIVE_WEB_FORM",
            "taxonomy_category": cat,
            "severity": sev,
            "title": minimized["title"],
            "description_minimized": minimized["description_minimized"],
            "cve_id": data.get("cve_id") or None,
            "cwe_id": data.get("cwe_id") or None,
            "vendor_product": data.get("vendor_product") or None,
            "threat_actor": data.get("threat_actor") or None,
            "threat_source": data.get("threat_source") or None,
            "adverse_impact": data.get("adverse_impact") or None,
            "pii_redacted_count": minimized["pii_redacted_count"],
            "is_complete": 1 if val["is_complete"] else 0,
            "form_fields_filled": val["fields_filled"],
            "created_at": datetime.now(timezone.utc).isoformat(),
        },
        dedup={
            "cluster_id": d_res["pred_cluster"],
            "canonical_report_id": d_res["canonical_report_id"],
            "is_duplicate": d_res["is_duplicate"],
            "similarity_score": d_res["similarity_score"],
            "method": d_res["method"],
        },
        triage={
            "predicted_category": pred_cat,
            "priority": routing["priority"],
            "assigned_channel": routing["assigned_channel"],
            "triage_latency_ms": t_ms,
        },
        feedback=fb,
    )

    return jsonify({
        "report_id": report_id,
        "tracking_token": raw_token,
        "is_complete": val["is_complete"],
        "pii_redacted_count": minimized["pii_redacted_count"],
        "dedup": d_res,
        "triage": {"predicted_category": pred_cat, **routing, "triage_latency_ms": t_ms},
        "feedback": fb,
    }), 201


@app.route("/api/feedback/<token>", methods=["GET"])
def api_feedback(token: str):
    res = lookup_feedback_by_token_hash(SQLITE_DB_PATH, hash_tracking_token(token))
    if not res:
        return jsonify({"error": "Mã theo dõi không hợp lệ hoặc không tồn tại"}), 404
    return jsonify(res)


@app.route("/api/analytics", methods=["GET"])
def api_analytics():
    return jsonify(fetch_analytics_summary(SQLITE_DB_PATH))


if __name__ == "__main__":
    bootstrap_system()
    app.run(host="127.0.0.1", port=5050, debug=False)
