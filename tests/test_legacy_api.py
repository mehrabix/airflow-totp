"""Tests for the legacy FAB security login API with TOTP enforcement."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flask import Flask

from totp_auth.legacy_api import TotpSecurityApi

LOGIN_PATH = "/api/v1/security/login"


class TotpSecurityApiTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(TESTING=True, SECRET_KEY="test-secret")
        self.app.appbuilder = SimpleNamespace(
            sm=SimpleNamespace(api_login_allow_multiple_providers=True)
        )
        self.user = SimpleNamespace(id=7, username="alice")
        self.sm = SimpleNamespace(
            auth_user_db=MagicMock(return_value=self.user),
            auth_user_ldap=MagicMock(return_value=self.user),
        )
        self.api = TotpSecurityApi()
        self.api.appbuilder = SimpleNamespace(sm=self.sm)

        access_patch = patch(
            "totp_auth.legacy_api.create_access_token", return_value="access-token"
        )
        self.create_access_token = access_patch.start()
        self.addCleanup(access_patch.stop)

        refresh_patch = patch(
            "totp_auth.legacy_api.create_refresh_token", return_value="refresh-token"
        )
        self.create_refresh_token = refresh_patch.start()
        self.addCleanup(refresh_patch.stop)

        verify_patch = patch(
            "totp_auth.legacy_api.verify_confirmed_code", return_value=True
        )
        self.verify = verify_patch.start()
        self.addCleanup(verify_patch.stop)

    def _post_json(self, payload):
        with self.app.test_request_context(
            LOGIN_PATH, method="POST", json=payload
        ):
            return self.api.login()

    def _post_raw(self, data, content_type):
        with self.app.test_request_context(
            LOGIN_PATH, method="POST", data=data, content_type=content_type
        ):
            return self.api.login()

    def test_non_json_and_malformed_payloads_return_400(self):
        response = self._post_raw(
            "username=alice&password=pw", "application/x-www-form-urlencoded"
        )
        self.assertEqual(response.status_code, 400)

        response = self._post_raw("{not-valid-json", "application/json")
        self.assertEqual(response.status_code, 400)

        response = self._post_json(["not", "an", "object"])
        self.assertEqual(response.status_code, 400)

        self.sm.auth_user_db.assert_not_called()
        self.sm.auth_user_ldap.assert_not_called()
        self.verify.assert_not_called()
        self.create_access_token.assert_not_called()

    def test_validation_errors_return_400(self):
        for payload in (
            {},
            {"username": "alice"},
            {"password": "pw"},
            {
                "username": "alice",
                "password": "pw",
                "provider": "oauth",
                "totp_code": "123456",
            },
        ):
            with self.subTest(payload=payload):
                response = self._post_json(payload)
                self.assertEqual(response.status_code, 400)
        self.sm.auth_user_db.assert_not_called()
        self.verify.assert_not_called()
        self.create_access_token.assert_not_called()

    def test_invalid_password_returns_401_without_totp_check(self):
        self.sm.auth_user_db.return_value = None
        response = self._post_json(
            {
                "username": "alice",
                "password": "wrong",
                "provider": "db",
                "totp_code": "123456",
            }
        )
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("access_token", response.get_json())
        self.sm.auth_user_db.assert_called_once_with("alice", "wrong")
        self.verify.assert_not_called()
        self.create_access_token.assert_not_called()

    def test_missing_or_non_string_totp_returns_401_without_querying_store(self):
        for payload in (
            {"username": "alice", "password": "pw", "provider": "db"},
            {
                "username": "alice",
                "password": "pw",
                "provider": "db",
                "totp_code": None,
            },
            {
                "username": "alice",
                "password": "pw",
                "provider": "db",
                "totp_code": 123456,
            },
        ):
            with self.subTest(payload=payload):
                response = self._post_json(payload)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn("access_token", response.get_json())
        self.verify.assert_not_called()
        self.create_access_token.assert_not_called()

    def test_invalid_totp_returns_401_and_no_tokens(self):
        self.verify.return_value = False
        response = self._post_json(
            {
                "username": "alice",
                "password": "pw",
                "provider": "db",
                "totp_code": "000000",
            }
        )
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("access_token", response.get_json())
        self.verify.assert_called_once_with(7, "000000")
        self.create_access_token.assert_not_called()
        self.create_refresh_token.assert_not_called()

    def test_valid_db_login_requires_totp_and_returns_access_token_only(self):
        response = self._post_json(
            {
                "username": "alice",
                "password": "pw",
                "provider": "db",
                "totp_code": "123456",
            }
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body, {"access_token": "access-token"})
        self.sm.auth_user_db.assert_called_once_with("alice", "pw")
        self.sm.auth_user_ldap.assert_not_called()
        self.verify.assert_called_once_with(7, "123456")
        self.create_access_token.assert_called_once_with(identity="7", fresh=True)
        self.create_refresh_token.assert_not_called()

    def test_refresh_token_is_only_returned_when_requested(self):
        base = {
            "username": "alice",
            "password": "pw",
            "provider": "db",
            "totp_code": "123456",
        }
        response = self._post_json({**base, "refresh": False})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("refresh_token", response.get_json())
        self.create_refresh_token.assert_not_called()

        response = self._post_json({**base, "refresh": True})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(
            body, {"access_token": "access-token", "refresh_token": "refresh-token"}
        )
        self.create_refresh_token.assert_called_once_with(identity="7")

    def test_ldap_login_path_is_totp_enforced(self):
        self.verify.return_value = False
        response = self._post_json(
            {
                "username": "alice",
                "password": "pw",
                "provider": "ldap",
                "totp_code": "000000",
            }
        )
        self.assertEqual(response.status_code, 401)
        self.sm.auth_user_ldap.assert_called_once_with("alice", "pw")
        self.sm.auth_user_db.assert_not_called()
        self.create_access_token.assert_not_called()

        self.verify.reset_mock()
        self.verify.return_value = True
        response = self._post_json(
            {
                "username": "alice",
                "password": "pw",
                "provider": "ldap",
                "totp_code": "123456",
            }
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"access_token": "access-token"})
        self.sm.auth_user_ldap.assert_called_with("alice", "pw")
        self.sm.auth_user_db.assert_not_called()
        self.verify.assert_called_once_with(7, "123456")
        self.create_access_token.assert_called_once_with(identity="7", fresh=True)


if __name__ == "__main__":
    unittest.main()
