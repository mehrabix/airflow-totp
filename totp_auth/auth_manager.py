"""FAB auth manager that requires a TOTP code when issuing API tokens."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from flask_appbuilder.const import AUTH_DB, AUTH_LDAP

from airflow.providers.fab.auth_manager.fab_auth_manager import FabAuthManager
from airflow.providers.fab.auth_manager.security_manager.passwords import is_empty_password

from totp_auth.totp_store import verify_confirmed_code

if TYPE_CHECKING:
    from airflow.providers.fab.auth_manager.models import User

log = logging.getLogger(__name__)


class TotpFabAuthManager(FabAuthManager):
    """FabAuthManager that requires TOTP credentials in ``create_token``."""

    def create_token(self, headers: dict[str, str], body: dict[str, Any]) -> User | None:
        username = body.get("username")
        password = body.get("password")
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not username
            or is_empty_password(password)
        ):
            raise ValueError("Username and password must be provided")

        auth_type = self.security_manager.auth_type
        if auth_type == AUTH_LDAP:
            user = self.security_manager.auth_user_ldap(username, password, rotate_session_id=False)
        elif auth_type == AUTH_DB:
            user = self.security_manager.auth_user_db(username, password, rotate_session_id=False)
        else:
            return None
        if not user:
            return None

        totp_code = body.get("totp_code")
        if not isinstance(totp_code, str) or not verify_confirmed_code(user.id, totp_code):
            log.warning("TOTP verification failed for API token request of user %s", user.username)
            return None
        return user
