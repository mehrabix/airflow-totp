"""Tests for TOTP enforcement in the Airflow API token-issuing auth manager."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flask_appbuilder.const import AUTH_DB, AUTH_LDAP

from airflow.providers.fab.auth_manager.fab_auth_manager import FabAuthManager
from totp_auth.auth_manager import TotpFabAuthManager


class TotpFabAuthManagerTests(unittest.TestCase):
    def setUp(self):
        self.user = SimpleNamespace(id=42, username="alice")
        self.sm = SimpleNamespace(
            auth_type=AUTH_DB,
            auth_user_db=MagicMock(return_value=self.user),
            auth_user_ldap=MagicMock(return_value=self.user),
        )
        # Bypass FabAuthManager.__init__ (which needs an Airflow context) and inject
        # a fake cached_property value for security_manager.
        self.manager = TotpFabAuthManager.__new__(TotpFabAuthManager)
        self.manager.__dict__["security_manager"] = self.sm

        verify_patch = patch(
            "totp_auth.auth_manager.verify_confirmed_code", return_value=True
        )
        self.verify = verify_patch.start()
        self.addCleanup(verify_patch.stop)

    def _call(self, body):
        return self.manager.create_token({}, body)

    def test_invalid_credentials_are_rejected_before_any_backend_call(self):
        invalid_bodies = [
            {},
            {"username": "alice"},
            {"password": "pw"},
            {"username": "", "password": "pw"},
            {"username": "alice", "password": ""},
            {"username": "alice", "password": "\x00\x00"},
            {"username": 123, "password": "pw"},
            {"username": "alice", "password": 123},
            {"username": None, "password": None},
        ]
        for body in invalid_bodies:
            with self.subTest(body=body):
                with self.assertRaises(ValueError):
                    self._call(body)
        self.sm.auth_user_db.assert_not_called()
        self.sm.auth_user_ldap.assert_not_called()
        self.verify.assert_not_called()

    def test_failed_password_does_not_verify_totp(self):
        self.sm.auth_user_db.return_value = None
        result = self._call(
            {"username": "alice", "password": "wrong", "totp_code": "123456"}
        )
        self.assertIsNone(result)
        self.sm.auth_user_db.assert_called_once_with(
            "alice", "wrong", rotate_session_id=False
        )
        self.verify.assert_not_called()

    def test_missing_or_non_string_totp_does_not_query_totp_store(self):
        for body in (
            {"username": "alice", "password": "pw"},
            {"username": "alice", "password": "pw", "totp_code": None},
            {"username": "alice", "password": "pw", "totp_code": 123456},
            {"username": "alice", "password": "pw", "totp_code": ["123456"]},
        ):
            with self.subTest(body=body):
                self.assertIsNone(self._call(body))
        self.verify.assert_not_called()

    def test_invalid_totp_code_returns_none_and_issues_no_user(self):
        self.verify.return_value = False
        result = self._call(
            {"username": "alice", "password": "pw", "totp_code": "000000"}
        )
        self.assertIsNone(result)
        self.sm.auth_user_db.assert_called_once_with(
            "alice", "pw", rotate_session_id=False
        )
        self.verify.assert_called_once_with(self.user.id, "000000")

    def test_valid_db_credentials_and_totp_return_user(self):
        result = self._call(
            {"username": "alice", "password": "pw", "totp_code": " 123456 "}
        )
        self.assertIs(result, self.user)
        self.sm.auth_user_db.assert_called_once_with(
            "alice", "pw", rotate_session_id=False
        )
        self.sm.auth_user_ldap.assert_not_called()
        self.verify.assert_called_once_with(self.user.id, " 123456 ")

    def test_ldap_authentication_path_is_totp_enforced(self):
        self.sm.auth_type = AUTH_LDAP
        result = self._call(
            {"username": "alice", "password": "pw", "totp_code": "123456"}
        )
        self.assertIs(result, self.user)
        self.sm.auth_user_ldap.assert_called_once_with(
            "alice", "pw", rotate_session_id=False
        )
        self.sm.auth_user_db.assert_not_called()
        self.verify.assert_called_once_with(self.user.id, "123456")

    def test_unsupported_auth_type_returns_none_without_totp_check(self):
        self.sm.auth_type = "unsupported"
        result = self._call(
            {"username": "alice", "password": "pw", "totp_code": "123456"}
        )
        self.assertIsNone(result)
        self.sm.auth_user_db.assert_not_called()
        self.sm.auth_user_ldap.assert_not_called()
        self.verify.assert_not_called()

    def test_create_token_overrides_base_and_never_calls_super(self):
        self.assertIsNot(TotpFabAuthManager.create_token, FabAuthManager.create_token)
        with patch.object(
            FabAuthManager,
            "create_token",
            side_effect=AssertionError("super().create_token must not be called"),
        ):
            valid = self._call(
                {"username": "alice", "password": "pw", "totp_code": "123456"}
            )
            self.assertIs(valid, self.user)
            self.verify.return_value = False
            invalid = self._call(
                {"username": "alice", "password": "pw", "totp_code": "000000"}
            )
            self.assertIsNone(invalid)


if __name__ == "__main__":
    unittest.main()
