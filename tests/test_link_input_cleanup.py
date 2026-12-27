"""Regression tests for behavior-rule, preview URL, and preview-file cleanup (#137)."""

import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1000, dklen
    )

import admin_panel
import app as app_module
import config
import database


class LinkInputCleanupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.upload_dir = os.path.join(self.tmp.name, "uploads")
        os.makedirs(self.upload_dir, exist_ok=True)

        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.flask_app.config["UPLOAD_FOLDER"] = self.upload_dir
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO users (username, email, password_hash, membership_tier) VALUES (?, ?, ?, ?)",
            ("alice", "alice@example.com", "hash", "pro"),
        )
        self.user_id = conn.execute("SELECT id FROM users WHERE username = 'alice'").fetchone()[0]
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "alice"

    def _conn(self):
        return sqlite3.connect(self.db_path)

    def test_create_rejects_unknown_behavior_rule(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "drop_table",
                "code": "bad-rule",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        count = conn.execute("SELECT COUNT(*) FROM links WHERE code = ?", ("bad-rule",)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_update_rejects_unknown_behavior_rule(self):
        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, behavior_rule, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "upd1", "https://example.com", "standard"),
        ).lastrowid
        conn.commit()
        conn.close()

        response = self.client.post(
            "/update-link",
            data=json.dumps(
                {
                    "link_id": link_id,
                    "primary_url": "https://example.com",
                    "behavior_rule": "javascript:alert(1)",
                }
            ),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        conn = self._conn()
        rule = conn.execute("SELECT behavior_rule FROM links WHERE id = ?", (link_id,)).fetchone()[0]
        conn.close()
        self.assertEqual(rule, "standard")

    def test_create_rejects_javascript_preview_url(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "behavior_rule": "standard",
                "code": "js-preview",
                "preview_image_url": "javascript:alert(1)",
            },
            follow_redirects=False,
        )
        self.assertEqual(response.status_code, 302)
        conn = self._conn()
        count = conn.execute("SELECT COUNT(*) FROM links WHERE code = ?", ("js-preview",)).fetchone()[0]
        conn.close()
        self.assertEqual(count, 0)

    def test_delete_link_removes_unreferenced_preview_upload(self):
        filename = "preview_del_1.png"
        path = os.path.join(self.upload_dir, filename)
        with open(path, "wb") as handle:
            handle.write(b"png")

        conn = self._conn()
        link_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "delprev", "https://example.com", filename),
        ).lastrowid
        conn.commit()
        conn.close()

        response = self.client.post(f"/delete-link/{link_id}")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(os.path.exists(path))

    def test_delete_link_keeps_preview_upload_still_used_by_another_link(self):
        filename = "preview_shared.png"
        path = os.path.join(self.upload_dir, filename)
        with open(path, "wb") as handle:
            handle.write(b"png")

        conn = self._conn()
        first_id = conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "share1", "https://example.com", filename),
        ).lastrowid
        conn.execute(
            "INSERT INTO links (user_id, code, primary_url, preview_image, created_at) VALUES (?, ?, ?, ?, datetime('now'))",
            (self.user_id, "share2", "https://example.com", filename),
        )
        conn.commit()
        conn.close()

        response = self.client.post(f"/delete-link/{first_id}")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(os.path.exists(path))
