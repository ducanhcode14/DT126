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


class TestIntegrationWorkflow(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "test_irs.db"
        db.init_db(self.db_path)
        web_app.SQLITE_DB_PATH = self.db_path
        self.client = web_app.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_end_to_end_submit_dedup_and_feedback_lookup(self):
        payload = {
            "mode": "variant",
            "taxonomy_category": "NONCRITICAL_NEAR_MISS",
            "severity": "HIGH",
            "title": "Blocked suspicious phishing email targeting finance",
            "description": "Employee reported phishing email from attacker@evil.example containing link to credential harvester, blocked by proxy. Internal IP 10.1.2.3.",
            "vendor_product": "Email Gateway",
        }
        resp = self.client.post("/api/submit", json=payload)
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertTrue(body["is_complete"])
        self.assertGreaterEqual(body["pii_redacted_count"], 2)
        token = body["tracking_token"]

        # Lookup anonymous feedback using tracking token
        fb_resp = self.client.get(f"/api/feedback/{token}")
        self.assertEqual(fb_resp.status_code, 200)
        fb_data = fb_resp.get_json()
        self.assertNotIn("attacker@evil.example", fb_data["description_minimized"])
        self.assertNotIn("10.1.2.3", fb_data["description_minimized"])

        # Submit duplicate report -> should link to same cluster
        resp2 = self.client.post("/api/submit", json=payload)
        self.assertEqual(resp2.status_code, 201)
        body2 = resp2.get_json()
        self.assertTrue(body2["dedup"]["is_duplicate"])


if __name__ == "__main__":
    unittest.main()
