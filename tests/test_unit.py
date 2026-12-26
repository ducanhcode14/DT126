#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.deduplication import BaselineExactHashDeduplicator, HybridSemanticDeduplicator, evaluate_deduplication
from src.privacy import hash_tracking_token, has_residual_pii, issue_anonymous_tracking_token, sanitize_and_minimize
from src.taxonomy import evaluate_empirical_completion_rate


class TestUnitComponents(unittest.TestCase):
    def test_pii_redaction_and_token(self):
        fake_api_key = "sk-" + "1234567890abcdef1234"
        raw = f"User alice@company.com on 192.168.10.45 leaked {fake_api_key} and pwd=Secret123"
        cleaned, counts = sanitize_and_minimize(raw)
        self.assertFalse(has_residual_pii(cleaned))
        self.assertGreaterEqual(sum(counts.values()), 4)

        tok, h1 = issue_anonymous_tracking_token()
        h2 = hash_tracking_token(tok)
        self.assertEqual(h1, h2)
        self.assertTrue(tok.startswith("DT126-"))

    def test_empirical_completion_rate(self):
        records = [
            {
                "taxonomy_category": "NONCRITICAL_NEAR_MISS",
                "raw_field_flags": {"has_title": True, "has_description": True, "has_source_ip": False},
            },
            {
                "taxonomy_category": "CRITICAL_INCIDENT",
                "raw_field_flags": {"has_title": True, "has_description": True, "has_impact": True},
            },
        ]
        res = evaluate_empirical_completion_rate(records)
        self.assertEqual(res["baseline_completion_rate"], 0.0)
        self.assertEqual(res["variant_completion_rate"], 1.0)

    def test_hybrid_dedup_cluster(self):
        recs = [
            {
                "report_id": "R1",
                "title": "Apache HTTP Server path traversal",
                "description": "Path traversal vulnerability in Apache HTTP Server 2.4.49 allows remote file read",
                "cwe_id": "CWE-22",
                "vendor_product": "Apache HTTP Server",
                "taxonomy_category": "LATENT_VULNERABILITY",
                "cluster_id": "C1",
                "is_duplicate": False,
            },
            {
                "report_id": "R2",
                "title": "Apache HTTP Server directory traversal",
                "description": "Directory path traversal flaw in Apache HTTP Server 2.4.49 permits arbitrary file read",
                "cwe_id": "CWE-22",
                "vendor_product": "Apache HTTP Server",
                "taxonomy_category": "LATENT_VULNERABILITY",
                "cluster_id": "C1",
                "is_duplicate": True,
            },
        ]
        exact = BaselineExactHashDeduplicator().fit_predict(recs)
        hybrid = HybridSemanticDeduplicator(threshold=0.45, use_metadata=True).fit_predict(recs)
        self.assertFalse(exact[1]["is_duplicate"])
        self.assertTrue(hybrid[1]["is_duplicate"])
        metrics = evaluate_deduplication(recs, hybrid)
        self.assertEqual(metrics["duplicate_leakage_rate"], 0.0)


if __name__ == "__main__":
    unittest.main()
