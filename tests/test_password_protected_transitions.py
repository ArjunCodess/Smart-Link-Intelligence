"""Password-protected create/edit transitions must require and clear hashes (#205)."""

import hashlib
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

if not hasattr(hashlib, "scrypt"):
    hashlib.scrypt = lambda password, *, salt, n, r, p, maxmem=0, dklen=64: hashlib.pbkdf2_hmac(
        "sha256", password, salt, 1, dklen
    )

import admin_panel
import app as app_module
import config
import database
from werkzeug.security import check_password_hash, generate_password_hash


class PasswordProtectedTransitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = f"{self.tmp.name}/test.db"

        for mod in (database, admin_panel, config, app_module):
            patcher = patch.object(mod, "DATABASE", self.db_path)
            patcher.start()
            self.addCleanup(patcher.stop)

        self.flask_app = app_module.create_app()
        self.flask_app.config["TESTING"] = True
        self.client = self.flask_app.test_client()

        conn = sqlite3.connect(self.db_path)
        conn.execute(
            """
            INSERT INTO users (username, email, password_hash, membership_tier, premium_expires_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("elite", "elite@example.com", "hash", "elite", "2099-01-01T00:00:00+00:00"),
        )
        self.user_id = conn.execute(
            "SELECT id FROM users WHERE username = 'elite'"
        ).fetchone()[0]
        self.standard_id = conn.execute(
            """
            INSERT INTO links (user_id, code, primary_url, returning_url, cta_url, behavior_rule, created_at)
            VALUES (?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.user_id,
                "std1",
                "https://example.com/primary",
                "https://example.com/return",
                "https://example.com/cta",
                "standard",
            ),
        ).lastrowid
        self.protected_hash = generate_password_hash("keep-me")
        self.protected_id = conn.execute(
            """
            INSERT INTO links (
                user_id, code, primary_url, returning_url, cta_url,
                behavior_rule, password_hash, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
            """,
            (
                self.user_id,
                "pw1",
                "https://example.com/primary",
                "https://example.com/return",
                "https://example.com/cta",
                "password_protected",
                self.protected_hash,
            ),
        ).lastrowid
        conn.commit()
        conn.close()

        with self.client.session_transaction() as sess:
            sess["uid"] = self.user_id
            sess["username"] = "elite"

    def _link(self, link_id):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT behavior_rule, password_hash FROM links WHERE id = ?",
            (link_id,),
        ).fetchone()
        conn.close()
        return row

    def _link_by_code(self, code):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT behavior_rule, password_hash FROM links WHERE code = ?",
            (code,),
        ).fetchone()
        conn.close()
        return row

    def test_create_rejects_blank_password_for_password_protected_links(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "code": "blankpw",
                "behavior_rule": "password_protected",
                "password": "   ",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self._link_by_code("blankpw"))

    def test_create_stores_a_stripped_password_hash(self):
        response = self.client.post(
            "/create",
            data={
                "primary_url": "https://example.com",
                "code": "goodpw",
                "behavior_rule": "password_protected",
                "password": "  secret-pass  ",
            },
        )
        self.assertIn(response.status_code, (200, 302))
        row = self._link_by_code("goodpw")
        self.assertIsNotNone(row)
        self.assertEqual(row["behavior_rule"], "password_protected")
        self.assertTrue(check_password_hash(row["password_hash"], "secret-pass"))

    def test_update_rejects_switch_to_password_protected_without_password(self):
        response = self.client.post(
            "/update-link",
            json={
                "id": self.standard_id,
                "primary_url": "https://example.com/primary",
                "behavior_rule": "password_protected",
                "password": "",
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["success"])
        row = self._link(self.standard_id)
        self.assertEqual(row["behavior_rule"], "standard")
        self.assertIsNone(row["password_hash"])

    def test_update_rejects_non_string_password(self):
        response = self.client.post(
            "/update-link",
            json={
                "id": self.protected_id,
                "primary_url": "https://example.com/primary",
                "behavior_rule": "password_protected",
                "password": 12345,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(response.get_json()["success"])
        row = self._link(self.protected_id)
        self.assertEqual(row["password_hash"], self.protected_hash)

    def test_update_clears_password_hash_when_switching_to_progression(self):
        response = self.client.post(
            "/update-link",
            json={
                "id": self.protected_id,
                "primary_url": "https://example.com/primary",
                "returning_url": "https://example.com/return",
                "cta_url": "https://example.com/cta",
                "behavior_rule": "progression",
            },
        )
        self.assertEqual(response.status_code, 200)
        row = self._link(self.protected_id)
        self.assertEqual(row["behavior_rule"], "progression")
        self.assertIsNone(row["password_hash"])

    def test_update_strips_password_and_keeps_existing_hash_when_omitted(self):
        response = self.client.post(
            "/update-link",
            json={
                "id": self.protected_id,
                "primary_url": "https://example.com/primary",
                "behavior_rule": "password_protected",
                "password": "  next-pass  ",
            },
        )
        self.assertEqual(response.status_code, 200)
        row = self._link(self.protected_id)
        self.assertTrue(check_password_hash(row["password_hash"], "next-pass"))

        keep = self.client.post(
            "/update-link",
            json={
                "id": self.protected_id,
                "primary_url": "https://example.com/primary",
                "behavior_rule": "password_protected",
            },
        )
        self.assertEqual(keep.status_code, 200)
        kept = self._link(self.protected_id)
        self.assertTrue(check_password_hash(kept["password_hash"], "next-pass"))
