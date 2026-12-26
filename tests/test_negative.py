#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import app as web_app
from src import db


class TestNegativeAndSecurityCases(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_neg.db"
        db.init_db(self.db_path)
        web_app.SQLITE_DB_PATH = self.db_path
        self.client = web_app.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_baseline_incomplete_submission_flagged(self):
        # Missing required baseline technical/identity fields -> is_complete must be False
        resp = self.client.post("/api/submit", json={
            "mode": "baseline",
            "title": "Short incident",
            "description": "Suspicious login detected on workstation without source IP or asset id.",
        })
        self.assertEqual(resp.status_code, 201)
        self.assertFalse(resp.get_json()["is_complete"])

    def test_invalid_tracking_token_returns_404(self):
        resp = self.client.get("/api/feedback/DT126-NONEXISTENT0000")
        self.assertEqual(resp.status_code, 404)

    def test_sql_injection_and_secret_redaction(self):
        fake_gh_token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        payload = {
            "mode": "variant",
            "taxonomy_category": "LATENT_VULNERABILITY",
            "severity": "CRITICAL",
            "title": "Exposed secret'; DROP TABLE reports; --",
            "description": f"Found hardcoded token {fake_gh_token} and password=MySecretPass99 in repository config.",
            "reporter_email": "whistleblower@company.org",
            "reporter_ip": "172.16.5.10",
        }
        resp = self.client.post("/api/submit", json=payload)
        self.assertEqual(resp.status_code, 201)
        data = resp.get_json()
        self.assertGreaterEqual(data["pii_redacted_count"], 4)

        # Ensure SQLite table still intact and secret not stored
        summary = self.client.get("/api/analytics").get_json()
        self.assertEqual(summary["total_reports"], 1)
        fb = self.client.get(f"/api/feedback/{data['tracking_token']}").get_json()
        self.assertNotIn(fake_gh_token, fb["description_minimized"])
        self.assertNotIn("MySecretPass99", fb["description_minimized"])


if __name__ == "__main__":
    unittest.main()
