"""Encrypted per-user TOTP enrollment storage.

Secrets are stored in the Airflow metadata database, encrypted with the
configured ``AIRFLOW__CORE__FERNET_KEY``. Time steps that have already been
used are recorded so a code cannot be replayed within its validity window.
"""

from __future__ import annotations

import hmac
import re
import threading
import time
from dataclasses import dataclass

import pyotp
import segno
from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import text

TOTP_ISSUER = "Apache Airflow"
TOTP_INTERVAL_SECONDS = 30
TOTP_VALID_WINDOW = 1

_CODE_RE = re.compile(r"^[0-9]{6}$")

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS airflow_totp_enrollment (
    user_id INTEGER PRIMARY KEY REFERENCES ab_user(id) ON DELETE CASCADE,
    secret_encrypted TEXT NOT NULL,
    confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    last_used_step BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    confirmed_at TIMESTAMPTZ
)
"""

_SELECT_SQL = """
SELECT user_id, secret_encrypted, confirmed, last_used_step
FROM airflow_totp_enrollment
WHERE user_id = :user_id
"""

_schema_lock = threading.Lock()
_schema_ready = False


class TotpStoreError(RuntimeError):
    """Raised when TOTP enrollment data cannot be stored or decrypted."""


@dataclass(frozen=True)
class Enrollment:
    user_id: int
    secret: str
    confirmed: bool
    last_used_step: int | None


def _conf():
    from airflow.configuration import conf

    return conf


def _engine():
    from airflow import settings

    return settings.engine


def _fernet() -> Fernet:
    key = _conf().get("core", "FERNET_KEY", fallback="")
    if isinstance(key, str):
        key = key.strip()
    if not key:
        raise TotpStoreError("AIRFLOW__CORE__FERNET_KEY must be configured to store TOTP secrets.")
    try:
        return Fernet(key.encode() if isinstance(key, str) else key)
    except Exception as exc:
        raise TotpStoreError("AIRFLOW__CORE__FERNET_KEY is not a valid Fernet key.") from exc


def _encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def _decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise TotpStoreError(
            "Stored TOTP secret cannot be decrypted with the configured FERNET_KEY."
        ) from exc


def ensure_schema() -> None:
    global _schema_ready
    if _schema_ready:
        return
    with _schema_lock:
        if _schema_ready:
            return
        with _engine().begin() as conn:
            conn.execute(text(_CREATE_TABLE_SQL))
        _schema_ready = True


def _to_enrollment(row) -> Enrollment:
    return Enrollment(
        user_id=row["user_id"],
        secret=_decrypt(row["secret_encrypted"]),
        confirmed=bool(row["confirmed"]),
        last_used_step=row["last_used_step"],
    )


def get_enrollment(user_id: int) -> Enrollment | None:
    """Return the enrollment for ``user_id`` or ``None`` if there is none."""
    ensure_schema()
    with _engine().connect() as conn:
        row = conn.execute(text(_SELECT_SQL), {"user_id": user_id}).mappings().first()
    return _to_enrollment(row) if row is not None else None


def get_or_create_enrollment(user_id: int) -> Enrollment:
    """Return the existing enrollment, creating an unconfirmed one if needed."""
    ensure_schema()
    with _engine().begin() as conn:
        row = conn.execute(text(_SELECT_SQL), {"user_id": user_id}).mappings().first()
        if row is None:
            secret = pyotp.random_base32()
            conn.execute(
                text(
                    """
                    INSERT INTO airflow_totp_enrollment (user_id, secret_encrypted)
                    VALUES (:user_id, :secret_encrypted)
                    ON CONFLICT (user_id) DO NOTHING
                    """
                ),
                {"user_id": user_id, "secret_encrypted": _encrypt(secret)},
            )
            row = conn.execute(text(_SELECT_SQL), {"user_id": user_id}).mappings().first()
    if row is None:
        raise TotpStoreError("Could not create TOTP enrollment.")
    return _to_enrollment(row)


def _normalize_code(code: object) -> str | None:
    if not isinstance(code, str):
        return None
    code = code.strip()
    if not _CODE_RE.match(code):
        return None
    return code


def _current_step() -> int:
    return int(time.time()) // TOTP_INTERVAL_SECONDS


def _matching_step(secret: str, code: object, last_used_step: int | None) -> int | None:
    normalized = _normalize_code(code)
    if normalized is None:
        return None
    hotp = pyotp.HOTP(secret)
    now_step = _current_step()
    for offset in (0, -TOTP_VALID_WINDOW, TOTP_VALID_WINDOW):
        step = now_step + offset
        if last_used_step is not None and step <= last_used_step:
            continue
        expected = hotp.at(step)
        if hmac.compare_digest(expected, normalized):
            return step
    return None


def confirm_enrollment(user_id: int, code: object) -> bool:
    """Verify the first code and permanently confirm the enrollment.

    The matched time step is consumed atomically; returns ``True`` only when
    the enrollment was unconfirmed and the code was valid and unused.
    """
    ensure_schema()
    with _engine().begin() as conn:
        row = (
            conn.execute(
                text(
                    """
                    SELECT secret_encrypted, confirmed, last_used_step
                    FROM airflow_totp_enrollment
                    WHERE user_id = :user_id
                    FOR UPDATE
                    """
                ),
                {"user_id": user_id},
            )
            .mappings()
            .first()
        )
        if row is None or row["confirmed"]:
            return False
        secret = _decrypt(row["secret_encrypted"])
        step = _matching_step(secret, code, row["last_used_step"])
        if step is None:
            return False
        result = conn.execute(
            text(
                """
                UPDATE airflow_totp_enrollment
                SET confirmed = TRUE,
                    confirmed_at = CURRENT_TIMESTAMP,
                    last_used_step = :step
                WHERE user_id = :user_id
                  AND confirmed = FALSE
                  AND (last_used_step IS NULL OR last_used_step < :step)
                """
            ),
            {"user_id": user_id, "step": step},
        )
        return result.rowcount == 1


def verify_confirmed_code(user_id: int, code: object) -> bool:
    """Verify a TOTP code for a confirmed enrollment and consume its time step."""
    ensure_schema()
    with _engine().begin() as conn:
        row = (
            conn.execute(
                text(
                    """
                    SELECT secret_encrypted, confirmed, last_used_step
                    FROM airflow_totp_enrollment
                    WHERE user_id = :user_id
                    FOR UPDATE
                    """
                ),
                {"user_id": user_id},
            )
            .mappings()
            .first()
        )
        if row is None or not row["confirmed"]:
            return False
        secret = _decrypt(row["secret_encrypted"])
        step = _matching_step(secret, code, row["last_used_step"])
        if step is None:
            return False
        result = conn.execute(
            text(
                """
                UPDATE airflow_totp_enrollment
                SET last_used_step = :step
                WHERE user_id = :user_id
                  AND confirmed = TRUE
                  AND (last_used_step IS NULL OR last_used_step < :step)
                """
            ),
            {"user_id": user_id, "step": step},
        )
        return result.rowcount == 1


def build_provisioning_uri(secret: str, username: str) -> str:
    """Return the ``otpauth://`` URI understood by Google Authenticator."""
    return pyotp.TOTP(secret, interval=TOTP_INTERVAL_SECONDS).provisioning_uri(
        name=username,
        issuer_name=TOTP_ISSUER,
    )


def build_qr_svg(provisioning_uri: str) -> str:
    """Return an inline SVG QR code for ``provisioning_uri``."""
    return segno.make(provisioning_uri, error="m").svg_inline(scale=4, border=2)
