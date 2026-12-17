"""FAB security manager that wires in TOTP-enforcing views and APIs."""

from __future__ import annotations

from pathlib import Path

from flask import current_app
from jinja2 import ChoiceLoader, FileSystemLoader

from airflow.providers.fab.auth_manager.security_manager.override import (
    FabAirflowSecurityManagerOverride,
)

from totp_auth.legacy_api import TotpSecurityApi
from totp_auth.views import TotpAuthDBView

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def install_template_loader(app) -> None:
    """Append the package template directory to the Flask app's Jinja loader."""
    if getattr(app, "_totp_templates_installed", False):
        return
    existing = app.jinja_env.loader
    extra = FileSystemLoader(str(TEMPLATES_DIR))
    app.jinja_env.loader = ChoiceLoader([existing, extra]) if existing is not None else extra
    app._totp_templates_installed = True


class TotpSecurityManager(FabAirflowSecurityManagerOverride):
    authdbview = TotpAuthDBView
    security_api = TotpSecurityApi

    def register_views(self) -> None:
        try:
            install_template_loader(current_app._get_current_object())
        except RuntimeError:
            pass
        super().register_views()
