#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SQLite Persistence Layer for DT126 Incident Reporting Prototype.
Tables: reports, dedup_clusters, triage_decisions, feedback_events.
"""

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT UNIQUE NOT NULL,
    tracking_token_hash TEXT NOT NULL,
    mode TEXT NOT NULL,
    source_dataset TEXT NOT NULL,
    taxonomy_category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description_minimized TEXT NOT NULL,
    cve_id TEXT,
    cwe_id TEXT,
    vendor_product TEXT,
    threat_actor TEXT,
    threat_source TEXT,
    adverse_impact TEXT,
    pii_redacted_count INTEGER NOT NULL DEFAULT 0,
    is_complete INTEGER NOT NULL DEFAULT 1,
    form_fields_filled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dedup_clusters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    cluster_id TEXT NOT NULL,
    canonical_report_id TEXT NOT NULL,
    is_duplicate INTEGER NOT NULL DEFAULT 0,
    similarity_score REAL NOT NULL DEFAULT 0.0,
    method TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS triage_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    predicted_category TEXT NOT NULL,
    priority TEXT NOT NULL,
    assigned_channel TEXT NOT NULL,
    triage_latency_ms REAL NOT NULL,
    decided_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feedback_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_id TEXT NOT NULL,
    tracking_token_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    learning_summary TEXT NOT NULL,
    recommended_action TEXT NOT NULL,
    sent_at TEXT NOT NULL
);
"""


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path) -> None:
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def insert_report_bundle(
    db_path: Path,
    report: Dict[str, Any],
    dedup: Dict[str, Any],
    triage: Dict[str, Any],
    feedback: Dict[str, Any],
) -> None:
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO reports (
                report_id, tracking_token_hash, mode, source_dataset, taxonomy_category,
                severity, title, description_minimized, cve_id, cwe_id, vendor_product,
                threat_actor, threat_source, adverse_impact, pii_redacted_count,
                is_complete, form_fields_filled, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["report_id"],
                report["tracking_token_hash"],
                report["mode"],
                report["source_dataset"],
                report["taxonomy_category"],
                report["severity"],
                report["title"],
                report["description_minimized"],
                report.get("cve_id"),
                report.get("cwe_id"),
                report.get("vendor_product"),
                report.get("threat_actor"),
                report.get("threat_source"),
                report.get("adverse_impact"),
                int(report.get("pii_redacted_count", 0)),
                int(report.get("is_complete", 1)),
                int(report.get("form_fields_filled", 0)),
                report["created_at"],
            ),
        )
        conn.execute(
            """
            INSERT INTO dedup_clusters (
                report_id, cluster_id, canonical_report_id, is_duplicate,
                similarity_score, method, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["report_id"],
                dedup["cluster_id"],
                dedup["canonical_report_id"],
                int(dedup["is_duplicate"]),
                float(dedup["similarity_score"]),
                dedup["method"],
                report["created_at"],
            ),
        )
        conn.execute(
            """
            INSERT INTO triage_decisions (
                report_id, predicted_category, priority, assigned_channel,
                triage_latency_ms, decided_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                report["report_id"],
                triage["predicted_category"],
                triage["priority"],
                triage["assigned_channel"],
                float(triage["triage_latency_ms"]),
                report["created_at"],
            ),
        )
        conn.execute(
            """
            INSERT INTO feedback_events (
                report_id, tracking_token_hash, status, learning_summary,
                recommended_action, sent_at
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                report["report_id"],
                report["tracking_token_hash"],
                feedback["status"],
                feedback["learning_summary"],
                feedback["recommended_action"],
                report["created_at"],
            ),
        )
        conn.commit()


def lookup_feedback_by_token_hash(db_path: Path, token_hash: str) -> Optional[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT r.report_id, r.taxonomy_category, r.severity, r.title,
                   r.description_minimized, r.pii_redacted_count, r.created_at,
                   d.cluster_id, d.is_duplicate, d.similarity_score,
                   t.predicted_category, t.priority, t.assigned_channel,
                   f.status, f.learning_summary, f.recommended_action
            FROM reports r
            LEFT JOIN dedup_clusters d ON r.report_id = d.report_id
            LEFT JOIN triage_decisions t ON r.report_id = t.report_id
            LEFT JOIN feedback_events f ON r.report_id = f.report_id
            WHERE r.tracking_token_hash = ?
            ORDER BY f.id DESC LIMIT 1
            """,
            (token_hash,),
        ).fetchone()
    return dict(row) if row else None


def fetch_recent_reports(db_path: Path, limit: int = 100) -> List[Dict[str, Any]]:
    with get_connection(db_path) as conn:
        rows = conn.execute(
            """
            SELECT r.report_id, r.mode, r.source_dataset, r.taxonomy_category, r.severity,
                   r.title, r.description_minimized, r.cve_id, r.cwe_id, r.vendor_product,
                   r.pii_redacted_count, r.is_complete, r.created_at,
                   d.cluster_id, d.is_duplicate, d.similarity_score, d.method,
                   t.predicted_category, t.priority, t.assigned_channel, t.triage_latency_ms
            FROM reports r
            LEFT JOIN dedup_clusters d ON r.report_id = d.report_id
            LEFT JOIN triage_decisions t ON r.report_id = t.report_id
            ORDER BY r.id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def fetch_analytics_summary(db_path: Path) -> Dict[str, Any]:
    with get_connection(db_path) as conn:
        total = conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
        complete = conn.execute("SELECT COUNT(*) FROM reports WHERE is_complete = 1").fetchone()[0]
        dups = conn.execute("SELECT COUNT(*) FROM dedup_clusters WHERE is_duplicate = 1").fetchone()[0]
        redacted = conn.execute("SELECT COALESCE(SUM(pii_redacted_count), 0) FROM reports").fetchone()[0]
        avg_triage = conn.execute("SELECT COALESCE(AVG(triage_latency_ms), 0.0) FROM triage_decisions").fetchone()[0]
        by_tax = conn.execute(
            "SELECT taxonomy_category, COUNT(*) AS cnt FROM reports GROUP BY taxonomy_category"
        ).fetchall()
    return {
        "total_reports": total,
        "completion_rate": round(complete / total, 4) if total else 0.0,
        "duplicate_rate": round(dups / total, 4) if total else 0.0,
        "total_pii_redacted": int(redacted),
        "avg_triage_latency_ms": round(float(avg_triage), 3),
        "taxonomy_counts": {row["taxonomy_category"]: row["cnt"] for row in by_tax},
    }
