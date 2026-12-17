"""Legacy FAB security API with TOTP enforcement."""

from __future__ import annotations

from flask import Response, request
from flask_appbuilder.api import safe
from flask_appbuilder.const import (
    API_SECURITY_ACCESS_TOKEN_KEY,
    API_SECURITY_PROVIDER_DB,
    API_SECURITY_PROVIDER_LDAP,
    API_SECURITY_REFRESH_TOKEN_KEY,
)
from flask_appbuilder.security.api import SecurityApi
from flask_appbuilder.security.schemas import login_post
from flask_appbuilder.views import expose
from flask_jwt_extended import create_access_token, create_refresh_token
from marshmallow import ValidationError

from totp_auth.totp_store import verify_confirmed_code


class TotpSecurityApi(SecurityApi):
    """Replacement for FAB's ``/api/v1/security`` API that requires TOTP."""

    @expose("/login", methods=["POST"])
    @safe
    def login(self) -> Response:
        if not request.is_json:
            return self.response_400(message="Request payload is not JSON")
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return self.response_400(message="Request payload is not a JSON object")

        totp_code = payload.get("totp_code")
        login_data = {key: value for key, value in payload.items() if key != "totp_code"}
        try:
            login_payload = login_post.load(login_data)
        except ValidationError as error:
            return self.response_400(message=error.messages)

        user = None
        if login_payload["provider"] == API_SECURITY_PROVIDER_DB:
            user = self.appbuilder.sm.auth_user_db(
                login_payload["username"], login_payload["password"]
            )
        elif login_payload["provider"] == API_SECURITY_PROVIDER_LDAP:
            user = self.appbuilder.sm.auth_user_ldap(
                login_payload["username"], login_payload["password"]
            )
        if not user:
            return self.response_401()
        if not isinstance(totp_code, str) or not verify_confirmed_code(user.id, totp_code):
            return self.response_401()

        resp = {}
        resp[API_SECURITY_ACCESS_TOKEN_KEY] = create_access_token(
            identity=str(user.id), fresh=True
        )
        if login_payload.get("refresh"):
            resp[API_SECURITY_REFRESH_TOKEN_KEY] = create_refresh_token(identity=str(user.id))
        return self.response(200, **resp)
