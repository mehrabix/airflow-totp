"""Store-level tests for encrypted TOTP enrollment and replay protection.

These tests run against an isolated, temporary PostgreSQL database so they never
touch the live Airflow metadata database.
"""

from __future__ import annotations

import os
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import parse_qs, unquote, urlparse

import pyotp
from cryptography.fernet import Fernet
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from totp_auth import totp_store


def totp_at(secret: str, step: int) -> str:
    return pyotp.HOTP(secret).at(step)


class TotpStoreTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw_url = os.environ.get(
            "AIRFLOW__DATABASE__SQL_ALCHEMY_CONN",
            "postgresql+psycopg://airflow:airflow@postgres/airflow",
        )
        url = make_url(raw_url)
        cls.db_name = f"airflow_totp_test_{uuid.uuid4().hex[:12]}"
        cls.admin_engine = create_engine(
            url.set(database="postgres"), isolation_level="AUTOCOMMIT", pool_pre_ping=True
        )
        try:
            with cls.admin_engine.connect() as conn:
                conn.execute(text(f'CREATE DATABASE "{cls.db_name}"'))
        except Exception as exc:  # pragma: no cover - environment problem
            cls.admin_engine.dispose()
            raise unittest.SkipTest(f"PostgreSQL test database could not be created: {exc}") from exc

        cls.engine = create_engine(
            url.set(database=cls.db_name),
            pool_size=10,
            max_overflow=10,
            pool_pre_ping=True,
        )
        with cls.engine.begin() as conn:
            conn.execute(
                text("CREATE TABLE ab_user (id INTEGER PRIMARY KEY, username TEXT NOT NULL)")
            )
            conn.execute(
                text(
                    "INSERT INTO ab_user (id, username) VALUES "
                    "(1, 'alice'), (2, 'bob'), (3, 'carol')"
                )
            )
        cls._engine_patch = patch.object(totp_store, "_engine", side_effect=lambda: cls.engine)
        cls._engine_patch.start()

    @classmethod
    def tearDownClass(cls):
        cls._engine_patch.stop()
        cls.engine.dispose()
        with cls.admin_engine.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{cls.db_name}" WITH (FORCE)'))
        cls.admin_engine.dispose()

    def setUp(self):
        totp_store._schema_ready = False
        totp_store.ensure_schema()
        with self.engine.begin() as conn:
            conn.execute(text("DELETE FROM airflow_totp_enrollment"))
        self.step = 1_700_000_000 // 30
        self.fernet_key = Fernet.generate_key().decode()
        self._conf_patch = patch.object(
            totp_store,
            "_conf",
            return_value=SimpleNamespace(
                get=lambda section, key, fallback=None: (
                    self.fernet_key if key.upper() == "FERNET_KEY" else fallback
                )
            ),
        )
        self._conf_patch.start()
        self._step_patch = patch.object(
            totp_store, "_current_step", side_effect=lambda: self.step
        )
        self._step_patch.start()
        self.addCleanup(self._conf_patch.stop)
        self.addCleanup(self._step_patch.stop)

    def _enrolled(self, user_id=1, confirmed=True):
        enrollment = totp_store.get_or_create_enrollment(user_id)
        if confirmed:
            self.assertTrue(
                totp_store.confirm_enrollment(user_id, totp_at(enrollment.secret, self.step))
            )
        return enrollment.secret

    def test_secret_is_encrypted_at_rest_and_decrypted_on_read(self):
        enrollment = totp_store.get_or_create_enrollment(1)
        self.assertFalse(enrollment.confirmed)
        self.assertIsNone(enrollment.last_used_step)
        self.assertEqual(len(enrollment.secret), 32)
        # A second call must reuse the same pending secret.
        again = totp_store.get_or_create_enrollment(1)
        self.assertEqual(again.secret, enrollment.secret)

        with self.engine.connect() as conn:
            stored = conn.execute(
                text("SELECT secret_encrypted FROM airflow_totp_enrollment WHERE user_id = 1")
            ).scalar_one()
        self.assertNotEqual(stored, enrollment.secret)
        self.assertNotIn(enrollment.secret, stored)
        self.assertEqual(Fernet(self.fernet_key).decrypt(stored.encode()).decode(), enrollment.secret)
        self.assertEqual(totp_store.get_enrollment(1).secret, enrollment.secret)
        self.assertIsNone(totp_store.get_enrollment(2))

    def test_distinct_users_get_distinct_secrets(self):
        first = totp_store.get_or_create_enrollment(1)
        second = totp_store.get_or_create_enrollment(2)
        self.assertNotEqual(first.secret, second.secret)

    def test_missing_or_invalid_fernet_key_is_rejected(self):
        for value in ("", "not-a-valid-fernet-key"):
            with patch.object(
                totp_store,
                "_conf",
                return_value=SimpleNamespace(
                    get=lambda section, key, fallback=None, value=value: value
                ),
            ):
                with self.assertRaises(totp_store.TotpStoreError):
                    totp_store.get_or_create_enrollment(1)

    def test_corrupt_ciphertext_is_rejected(self):
        totp_store.get_or_create_enrollment(1)
        with self.engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE airflow_totp_enrollment SET secret_encrypted = 'corrupt' "
                    "WHERE user_id = 1"
                )
            )
        with self.assertRaises(totp_store.TotpStoreError):
            totp_store.get_enrollment(1)

    def test_provisioning_uri_and_qr(self):
        enrollment = totp_store.get_or_create_enrollment(1)
        uri = totp_store.build_provisioning_uri(enrollment.secret, "alice")
        parsed = urlparse(uri)
        self.assertEqual(parsed.scheme, "otpauth")
        self.assertEqual(parsed.netloc, "totp")
        self.assertIn("Apache Airflow", unquote(parsed.path))
        self.assertIn("alice", unquote(parsed.path))
        params = parse_qs(parsed.query)
        self.assertEqual(params["secret"], [enrollment.secret])
        self.assertEqual(params["issuer"], ["Apache Airflow"])

        svg = totp_store.build_qr_svg(uri)
        self.assertTrue(svg.startswith("<svg"))
        self.assertIn('class="segno"', svg)
        self.assertIn("</svg>", svg)

    def test_unconfirmed_enrollment_cannot_issue_verified_code(self):
        enrollment = totp_store.get_or_create_enrollment(1)
        code = totp_at(enrollment.secret, self.step)
        self.assertFalse(totp_store.verify_confirmed_code(1, code))
        # Still unconfirmed; a parallel confirmation may now complete it.
        self.assertTrue(totp_store.confirm_enrollment(1, code))
        self.assertTrue(totp_store.get_enrollment(1).confirmed)

    def test_wrong_and_malformed_codes_do_not_confirm(self):
        enrollment = totp_store.get_or_create_enrollment(1)
        good = totp_at(enrollment.secret, self.step)
        bad_code = f"{(int(good) + 1) % 1_000_000:06d}"
        for bad in (bad_code, "", "12345", "1234567", "abcdef", 123456, None):
            self.assertFalse(totp_store.confirm_enrollment(1, bad), repr(bad))
        self.assertFalse(totp_store.get_enrollment(1).confirmed)
        with self.engine.connect() as conn:
            confirmed_at = conn.execute(
                text("SELECT confirmed_at FROM airflow_totp_enrollment WHERE user_id = 1")
            ).scalar_one()
        self.assertIsNone(confirmed_at)

    def test_code_format_normalization(self):
        self.assertEqual(totp_store._normalize_code(" 123456 "), "123456")
        for bad in (None, 123456, "", "12345", "1234567", "12 3456", "abcdef"):
            self.assertIsNone(totp_store._normalize_code(bad), repr(bad))

    def test_valid_window_and_replay_protection(self):
        secret = self._enrolled(1)
        # Enrollment consumed self.step.
        self.step += 1
        # Previous, current, and next steps are in the ±1 window.
        self.assertEqual(totp_store._matching_step(secret, totp_at(secret, self.step), None), self.step)
        self.assertEqual(
            totp_store._matching_step(secret, totp_at(secret, self.step - 1), None), self.step - 1
        )
        self.assertEqual(
            totp_store._matching_step(secret, totp_at(secret, self.step + 1), None), self.step + 1
        )
        # Outside ±1 is rejected.
        self.assertIsNone(
            totp_store._matching_step(secret, totp_at(secret, self.step - 2), None)
        )
        self.assertIsNone(
            totp_store._matching_step(secret, totp_at(secret, self.step + 2), None)
        )
        # Used steps are rejected monotonically.
        self.assertIsNone(
            totp_store._matching_step(secret, totp_at(secret, self.step), self.step)
        )
        self.assertIsNone(
            totp_store._matching_step(secret, totp_at(secret, self.step - 1), self.step)
        )
        self.assertEqual(
            totp_store._matching_step(secret, totp_at(secret, self.step + 1), self.step),
            self.step + 1,
        )

    def test_verify_consumes_step_and_rejects_replay(self):
        secret = self._enrolled(1)
        used_step = self.step
        self.step += 1
        code = totp_at(secret, self.step)
        self.assertTrue(totp_store.verify_confirmed_code(1, code))
        self.assertEqual(totp_store.get_enrollment(1).last_used_step, self.step)
        # Replaying the exact same code must fail.
        self.assertFalse(totp_store.verify_confirmed_code(1, code))
        # The previous step code is also rejected even if inside the window.
        self.assertFalse(
            totp_store.verify_confirmed_code(1, totp_at(secret, used_step))
        )
        # A newer code works.
        self.step += 1
        self.assertTrue(totp_store.verify_confirmed_code(1, totp_at(secret, self.step)))
        self.assertFalse(totp_store.verify_confirmed_code(1, totp_at(secret, self.step)))

    def test_confirm_cannot_be_repeated(self):
        enrollment = totp_store.get_or_create_enrollment(1)
        self.assertTrue(
            totp_store.confirm_enrollment(1, totp_at(enrollment.secret, self.step))
        )
        self.step += 1
        self.assertFalse(
            totp_store.confirm_enrollment(1, totp_at(enrollment.secret, self.step))
        )

    def test_replay_protection_is_atomic_under_concurrency(self):
        secret = self._enrolled(2)
        self.step += 1
        code = totp_at(secret, self.step)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(
                pool.map(lambda _: totp_store.verify_confirmed_code(2, code), range(4))
            )
        self.assertEqual(sum(results), 1, results)

    def test_enrollment_is_scoped_per_user(self):
        secret = self._enrolled(1)
        self.step += 1
        code = totp_at(secret, self.step)
        # User 1's code must not verify an unconfirmed enrollment for user 2.
        totp_store.get_or_create_enrollment(2)
        self.assertFalse(totp_store.confirm_enrollment(2, code))
        self.assertFalse(totp_store.get_enrollment(2).confirmed)
        # Nor a confirmed enrollment for another user.
        self._enrolled(3)
        self.assertFalse(totp_store.verify_confirmed_code(3, code))
