"""Airflow webserver configuration.

Loads the custom FAB security manager that enforces Google Authenticator
(TOTP) verification on web login and the legacy FAB security API.
"""

from totp_auth.security_manager import TotpSecurityManager

SECURITY_MANAGER_CLASS = TotpSecurityManager
