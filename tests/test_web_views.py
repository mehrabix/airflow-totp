"""Behavioral tests for the web login and TOTP verification views."""

from __future__ import annotations

import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from flask import Flask, redirect as flask_redirect, session

from totp_auth import views
from totp_auth.views import (
    MAX_TOTP_ATTEMPTS,
    PENDING_SESSION_KEY,
    PENDING_TTL_SECONDS,
    TotpAuthDBView,
)


class TotpAuthDBViewTests(unittest.TestCase):
    NOW = 1_700_000_000

    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(
            TESTING=True,
            SECRET_KEY="test-secret",
            WTF_CSRF_ENABLED=False,
            SERVER_NAME="localhost",
        )

        @self.app.route("/login/totp/", endpoint="TotpAuthDBView.totp")
        def _totp_endpoint():
            return "totp endpoint"

        self.user = SimpleNamespace(id=1, username="alice", is_active=True)
        self.sm = SimpleNamespace(
            auth_user_db=MagicMock(return_value=self.user),
            get_user_by_id=MagicMock(return_value=self.user),
        )
        self.appbuilder = SimpleNamespace(
            sm=self.sm,
            get_url_for_login="/login/",
            get_url_for_login_with=lambda next_url: f"/login/?next={next_url}",
            get_url_for_index="/index",
        )

        self.view = TotpAuthDBView()
        self.view.appbuilder = self.appbuilder
        self.view.render_template = MagicMock(return_value="RENDERED")
        # Flask-Babel is not initialized in this minimal Flask app.
        self.view.invalid_login_message = "Invalid login"

        self.login_user = self._patch("login_user")
        self.redirect_if_authenticated = self._patch(
            "redirect_if_authenticated", return_value=None
        )
        self.get_safe_url = self._patch(
            "get_safe_url", side_effect=lambda value: value or "/index"
        )
        self.redirect = self._patch(
            "redirect",
            side_effect=lambda target, code=302: flask_redirect(target, code=code),
        )
        self.get_or_create_enrollment = self._patch("get_or_create_enrollment")
        self.get_enrollment = self._patch("get_enrollment", return_value=None)
        self.confirm_enrollment = self._patch("confirm_enrollment", return_value=False)
        self.verify_confirmed_code = self._patch(
            "verify_confirmed_code", return_value=False
        )
        self.build_provisioning_uri = self._patch(
            "build_provisioning_uri", return_value="otpauth://totp/Apache Airflow:alice"
        )
        self.build_qr_svg = self._patch("build_qr_svg", return_value="<svg>qr</svg>")
        time_patch = patch.object(views.time, "time", return_value=self.NOW)
        self.time = time_patch.start()
        self.addCleanup(time_patch.stop)

    def _patch(self, name, **kwargs):
        patcher = patch.object(views, name, **kwargs)
        mocked = patcher.start()
        self.addCleanup(patcher.stop)
        return mocked

    def _unconfirmed(self):
        return SimpleNamespace(
            user_id=1, secret="JBSWY3DPEHPK3PXP", confirmed=False, last_used_step=None
        )

    def _confirmed(self):
        return SimpleNamespace(
            user_id=1, secret="JBSWY3DPEHPK3PXP", confirmed=True, last_used_step=None
        )

    def _pending(self, **overrides):
        pending = {
            "user_id": 1,
            "next": "/dags",
            "started_at": self.NOW,
            "attempts": 0,
            "mode": "verify",
        }
        pending.update(overrides)
        return pending

    def _login_post(self, path="/login/", username="alice", password="pw"):
        with self.app.test_request_context(
            path, method="POST", data={"username": username, "password": password}
        ):
            return self.view.login()

    def _login_get(self, path="/login/"):
        with self.app.test_request_context(path, method="GET"):
            return self.view.login()

    def _totp_request(self, method="GET", data=None):
        with self.app.test_request_context(
            "/login/totp/", method=method, data=data
        ):
            return self.view.totp()

    # --- login / password stage -------------------------------------------

    def test_authenticated_user_is_redirected_away_from_login(self):
        self.redirect_if_authenticated.return_value = flask_redirect("/dashboard")
        response = self._login_get()
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.headers["Location"].endswith("/dashboard"))
        self.sm.auth_user_db.assert_not_called()
        self.login_user.assert_not_called()

    def test_login_get_renders_login_template(self):
        response = self._login_get()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_data(as_text=True), "RENDERED")
        self.assertEqual(self.view.render_template.call_args.args[0], self.view.login_template)
        self.assertIn("form", self.view.render_template.call_args.kwargs)
        self.login_user.assert_not_called()

    def test_invalid_password_does_not_start_pending_login_or_authenticate(self):
        self.sm.auth_user_db.return_value = None
        with self.app.test_request_context(
            "/login/?next=/dags", method="POST", data={"username": "alice", "password": "bad"}
        ):
            response = self.view.login()
            pending = session.get(PENDING_SESSION_KEY)
            session_keys = set(session.keys())
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login/?next=/dags", response.headers["Location"])
        self.assertIsNone(pending)
        self.assertNotIn("_user_id", session_keys)
        self.login_user.assert_not_called()
        self.get_or_create_enrollment.assert_not_called()
        self.view.render_template.assert_not_called()

    def test_password_only_success_does_not_log_in_user(self):
        self.get_or_create_enrollment.return_value = self._confirmed()
        with self.app.test_request_context(
            "/login/?next=/dags", method="POST", data={"username": "alice", "password": "pw"}
        ):
            response = self.view.login()
            pending = session[PENDING_SESSION_KEY]
            session_keys = set(session.keys())
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login/totp/", response.headers["Location"])
        self.login_user.assert_not_called()
        self.assertNotIn("_user_id", session_keys)
        self.assertEqual(pending["user_id"], 1)
        self.assertEqual(pending["next"], "/dags")
        self.assertEqual(pending["attempts"], 0)
        self.assertEqual(pending["mode"], "verify")
        self.assertEqual(pending["started_at"], self.NOW)
        self.get_safe_url.assert_called_once_with("/dags")
        self.sm.auth_user_db.assert_called_once_with("alice", "pw")

    def test_unconfirmed_user_gets_setup_mode(self):
        self.get_or_create_enrollment.return_value = self._unconfirmed()
        with self.app.test_request_context(
            "/login/", method="POST", data={"username": "alice", "password": "pw"}
        ):
            response = self.view.login()
            pending = session[PENDING_SESSION_KEY]
        self.assertEqual(response.status_code, 302)
        self.assertEqual(pending["mode"], "setup")
        self.assertEqual(pending["next"], "/index")
        self.login_user.assert_not_called()

    # --- TOTP stage: guards -----------------------------------------------

    def test_totp_without_pending_login_redirects_to_login(self):
        response = self._totp_request("GET")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login/")
        self.sm.get_user_by_id.assert_not_called()
        self.login_user.assert_not_called()

    def test_expired_pending_login_is_cleared_and_never_authenticates(self):
        expired = self._pending(started_at=self.NOW - PENDING_TTL_SECONDS - 1)
        with self.app.test_request_context("/login/totp/", method="GET"):
            session[PENDING_SESSION_KEY] = expired
            response = self.view.totp()
            remaining = session.get(PENDING_SESSION_KEY)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login/")
        self.assertIsNone(remaining)
        self.sm.get_user_by_id.assert_not_called()
        self.login_user.assert_not_called()
        self.view.render_template.assert_not_called()

    def test_pending_login_at_ttl_boundary_is_still_accepted(self):
        self.get_enrollment.return_value = self._confirmed()
        boundary = self._pending(started_at=self.NOW - PENDING_TTL_SECONDS)
        with self.app.test_request_context("/login/totp/", method="GET"):
            session[PENDING_SESSION_KEY] = boundary
            response = self.view.totp()
            pending = session.get(PENDING_SESSION_KEY)
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(pending)
        self.sm.get_user_by_id.assert_called_once_with(1)
        self.login_user.assert_not_called()

    def test_missing_or_inactive_user_is_rejected(self):
        for user in (None, SimpleNamespace(id=1, username="alice", is_active=False)):
            with self.subTest(user=user):
                self.sm.get_user_by_id.return_value = user
                self.get_enrollment.reset_mock()
                with self.app.test_request_context("/login/totp/", method="GET"):
                    session[PENDING_SESSION_KEY] = self._pending()
                    response = self.view.totp()
                    remaining = session.get(PENDING_SESSION_KEY)
                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers["Location"], "/login/")
                self.assertIsNone(remaining)
                self.get_enrollment.assert_not_called()
                self.login_user.assert_not_called()

    # --- TOTP stage: rendering --------------------------------------------

    def test_unconfirmed_enrollment_renders_setup_with_qr_and_secret(self):
        self.get_enrollment.return_value = None
        self.get_or_create_enrollment.return_value = self._unconfirmed()
        with self.app.test_request_context("/login/totp/", method="GET"):
            session[PENDING_SESSION_KEY] = self._pending(mode="setup")
            response = self.view.totp()
        self.assertEqual(response.status_code, 200)
        call = self.view.render_template.call_args
        self.assertEqual(call.args[0], "totp_setup.html")
        kwargs = call.kwargs
        self.assertEqual(kwargs["username"], "alice")
        self.assertEqual(kwargs["secret"], "JBSWY3DPEHPK3PXP")
        self.assertEqual(kwargs["provisioning_uri"], "otpauth://totp/Apache Airflow:alice")
        self.assertEqual(kwargs["qr_svg"], "<svg>qr</svg>")
        self.assertIsNone(kwargs["error"])
        self.build_provisioning_uri.assert_called_once_with(
            "JBSWY3DPEHPK3PXP", "alice"
        )
        self.build_qr_svg.assert_called_once_with("otpauth://totp/Apache Airflow:alice")
        self.login_user.assert_not_called()

    def test_confirmed_enrollment_renders_verify_without_secret_or_qr(self):
        self.get_enrollment.return_value = self._confirmed()
        with self.app.test_request_context("/login/totp/", method="GET"):
            session[PENDING_SESSION_KEY] = self._pending()
            response = self.view.totp()
        self.assertEqual(response.status_code, 200)
        self.get_or_create_enrollment.assert_not_called()
        call = self.view.render_template.call_args
        self.assertEqual(call.args[0], "totp_verify.html")
        kwargs = call.kwargs
        self.assertEqual(kwargs["username"], "alice")
        self.assertIsNone(kwargs["error"])
        self.assertNotIn("secret", kwargs)
        self.assertNotIn("qr_svg", kwargs)
        self.assertNotIn("provisioning_uri", kwargs)
        self.build_qr_svg.assert_not_called()
        self.login_user.assert_not_called()

    # --- TOTP stage: submissions ------------------------------------------

    def test_invalid_form_submission_does_not_verify_or_authenticate(self):
        self.get_enrollment.return_value = self._confirmed()
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={}
        ):
            session[PENDING_SESSION_KEY] = self._pending()
            response = self.view.totp()
            pending = session[PENDING_SESSION_KEY]
        self.assertEqual(response.status_code, 200)
        self.verify_confirmed_code.assert_not_called()
        self.confirm_enrollment.assert_not_called()
        self.login_user.assert_not_called()
        self.assertEqual(pending["attempts"], 0)
        self.assertEqual(
            self.view.render_template.call_args.kwargs["error"],
            "The verification request was invalid. Please try again.",
        )

    def test_wrong_setup_code_increments_attempts_without_login(self):
        self.get_enrollment.return_value = None
        self.get_or_create_enrollment.return_value = self._unconfirmed()
        self.confirm_enrollment.return_value = False
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "000000"}
        ):
            session[PENDING_SESSION_KEY] = self._pending(mode="setup")
            response = self.view.totp()
            pending = session[PENDING_SESSION_KEY]
        self.assertEqual(response.status_code, 200)
        self.confirm_enrollment.assert_called_once_with(1, "000000")
        self.verify_confirmed_code.assert_not_called()
        self.login_user.assert_not_called()
        self.assertEqual(pending["attempts"], 1)
        self.assertEqual(self.view.render_template.call_args.args[0], "totp_setup.html")
        self.assertEqual(
            self.view.render_template.call_args.kwargs["error"],
            "Invalid authentication code. Please try again.",
        )

    def test_wrong_verify_code_increments_attempts_without_login(self):
        self.get_enrollment.return_value = self._confirmed()
        self.verify_confirmed_code.return_value = False
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "000000"}
        ):
            session[PENDING_SESSION_KEY] = self._pending()
            response = self.view.totp()
            pending = session[PENDING_SESSION_KEY]
        self.assertEqual(response.status_code, 200)
        self.verify_confirmed_code.assert_called_once_with(1, "000000")
        self.confirm_enrollment.assert_not_called()
        self.login_user.assert_not_called()
        self.assertEqual(pending["attempts"], 1)
        self.assertEqual(self.view.render_template.call_args.args[0], "totp_verify.html")

    def test_max_failed_attempts_invalidates_pending_login(self):
        self.get_enrollment.return_value = self._confirmed()
        self.verify_confirmed_code.return_value = False
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "000000"}
        ):
            session[PENDING_SESSION_KEY] = self._pending(
                attempts=MAX_TOTP_ATTEMPTS - 1
            )
            response = self.view.totp()
            remaining = session.get(PENDING_SESSION_KEY)
            flashes = session.get("_flashes", [])
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/login/")
        self.assertIsNone(remaining)
        self.verify_confirmed_code.assert_called_once_with(1, "000000")
        self.login_user.assert_not_called()
        self.view.render_template.assert_not_called()
        self.assertTrue(
            any("Too many failed verification attempts" in message for _, message in flashes)
        )

    def test_valid_setup_code_confirms_enrollment_and_logs_in(self):
        self.get_enrollment.return_value = None
        self.get_or_create_enrollment.return_value = self._unconfirmed()
        self.confirm_enrollment.return_value = True
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "123456"}
        ):
            session[PENDING_SESSION_KEY] = self._pending(mode="setup")
            response = self.view.totp()
            remaining = session.get(PENDING_SESSION_KEY)
            flashes = session.get("_flashes", [])
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dags")
        self.assertIsNone(remaining)
        self.confirm_enrollment.assert_called_once_with(1, "123456")
        self.verify_confirmed_code.assert_not_called()
        self.login_user.assert_called_once_with(self.user, remember=False)
        self.assertTrue(
            any("Two-factor authentication is now enabled" in message for _, message in flashes)
        )

    def test_valid_verify_code_logs_in_and_uses_next_url(self):
        self.get_enrollment.return_value = self._confirmed()
        self.verify_confirmed_code.return_value = True
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "123456"}
        ):
            session[PENDING_SESSION_KEY] = self._pending(next="/dags?foo=bar")
            response = self.view.totp()
            remaining = session.get(PENDING_SESSION_KEY)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dags?foo=bar")
        self.assertIsNone(remaining)
        self.verify_confirmed_code.assert_called_once_with(1, "123456")
        self.login_user.assert_called_once_with(self.user, remember=False)

    def test_valid_code_without_next_uses_index_url(self):
        self.get_enrollment.return_value = self._confirmed()
        self.verify_confirmed_code.return_value = True
        with self.app.test_request_context(
            "/login/totp/", method="POST", data={"code": "123456"}
        ):
            session[PENDING_SESSION_KEY] = self._pending(next="")
            response = self.view.totp()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/index")
        self.login_user.assert_called_once_with(self.user, remember=False)


if __name__ == "__main__":
    unittest.main()
