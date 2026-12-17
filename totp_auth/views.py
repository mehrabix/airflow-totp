"""Web login views that require a TOTP code after password verification."""

from __future__ import annotations

import time

from flask import flash, redirect as flask_redirect, request, session, url_for
from flask_appbuilder import expose
from flask_appbuilder._compat import as_unicode
from flask_appbuilder.security.decorators import no_cache
from flask_appbuilder.security.forms import LoginForm_db
from flask_login import login_user
from flask_wtf import FlaskForm
from wtforms import StringField
from wtforms.validators import DataRequired

from airflow.providers.fab.auth_manager.views.auth_login import (
    CustomAuthDBView,
    redirect_if_authenticated,
)
from airflow.providers.fab.www.views import get_safe_url, redirect

from totp_auth.totp_store import (
    build_provisioning_uri,
    build_qr_svg,
    confirm_enrollment,
    get_enrollment,
    get_or_create_enrollment,
    verify_confirmed_code,
)

PENDING_SESSION_KEY = "_totp_pending"
PENDING_TTL_SECONDS = 300
MAX_TOTP_ATTEMPTS = 5


class TotpForm(FlaskForm):
    code = StringField("Authentication code", validators=[DataRequired()])


class TotpAuthDBView(CustomAuthDBView):
    """Password login followed by mandatory TOTP verification/enrollment."""

    @expose("/login/", methods=["GET", "POST"])
    @no_cache
    def login(self):
        if (response := redirect_if_authenticated()) is not None:
            return response

        form = LoginForm_db()
        if form.validate_on_submit():
            next_url = get_safe_url(request.args.get("next", ""))
            user = self.appbuilder.sm.auth_user_db(form.username.data, form.password.data)
            if not user:
                flash(as_unicode(self.invalid_login_message), "warning")
                return redirect(self.appbuilder.get_url_for_login_with(next_url))

            # Password verified. Do not call login_user until TOTP passes.
            enrollment = get_or_create_enrollment(user.id)
            session[PENDING_SESSION_KEY] = {
                "user_id": user.id,
                "next": next_url,
                "started_at": int(time.time()),
                "attempts": 0,
                "mode": "verify" if enrollment.confirmed else "setup",
            }
            return flask_redirect(url_for("TotpAuthDBView.totp"))

        return self.render_template(self.login_template, title=self.title, form=form)

    @expose("/login/totp/", methods=["GET", "POST"])
    @no_cache
    def totp(self):
        if (response := redirect_if_authenticated()) is not None:
            return response

        pending = session.get(PENDING_SESSION_KEY)
        if not isinstance(pending, dict) or "user_id" not in pending:
            flash("Please sign in with your username and password first.", "warning")
            return flask_redirect(self.appbuilder.get_url_for_login)

        if time.time() - float(pending.get("started_at", 0)) > PENDING_TTL_SECONDS:
            session.pop(PENDING_SESSION_KEY, None)
            flash("Two-factor authentication timed out. Please sign in again.", "warning")
            return flask_redirect(self.appbuilder.get_url_for_login)

        user = self.appbuilder.sm.get_user_by_id(pending["user_id"])
        if user is None or not user.is_active:
            session.pop(PENDING_SESSION_KEY, None)
            flash(as_unicode(self.invalid_login_message), "warning")
            return flask_redirect(self.appbuilder.get_url_for_login)

        enrollment = get_enrollment(user.id) or get_or_create_enrollment(user.id)
        form = TotpForm()
        error = None

        if request.method == "POST":
            if not form.validate_on_submit():
                error = "The verification request was invalid. Please try again."
            else:
                if enrollment.confirmed:
                    verified = verify_confirmed_code(user.id, form.code.data)
                    was_setup = False
                else:
                    verified = confirm_enrollment(user.id, form.code.data)
                    was_setup = verified

                if verified:
                    session.pop(PENDING_SESSION_KEY, None)
                    login_user(user, remember=False)
                    if was_setup:
                        flash("Two-factor authentication is now enabled for your account.", "success")
                    return redirect(pending.get("next") or self.appbuilder.get_url_for_index)

                attempts = int(pending.get("attempts", 0)) + 1
                if attempts >= MAX_TOTP_ATTEMPTS:
                    session.pop(PENDING_SESSION_KEY, None)
                    flash("Too many failed verification attempts. Please sign in again.", "warning")
                    return flask_redirect(self.appbuilder.get_url_for_login)
                pending["attempts"] = attempts
                session[PENDING_SESSION_KEY] = pending
                error = "Invalid authentication code. Please try again."

        if enrollment.confirmed:
            return self.render_template(
                "totp_verify.html",
                title="Two-factor authentication",
                form=form,
                error=error,
                username=user.username,
            )

        provisioning_uri = build_provisioning_uri(enrollment.secret, user.username)
        return self.render_template(
            "totp_setup.html",
            title="Set up two-factor authentication",
            form=form,
            error=error,
            username=user.username,
            secret=enrollment.secret,
            provisioning_uri=provisioning_uri,
            qr_svg=build_qr_svg(provisioning_uri),
        )
