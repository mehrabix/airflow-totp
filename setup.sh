#!/usr/bin/env bash
# Build and start the Airflow + Google Authenticator (TOTP) stack.
#
# On first run this creates a mode-600 .env with freshly generated secrets.
# Existing .env files are left untouched so enrollments and sessions keep working.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is required." >&2
    exit 1
fi
if ! docker compose version >/dev/null 2>&1; then
    echo "ERROR: docker compose v2 is required." >&2
    exit 1
fi

generate_fernet_key() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())'
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 32 | tr '+/' '-_'
    else
        echo "ERROR: python3 or openssl is required to generate FERNET_KEY." >&2
        exit 1
    fi
}

generate_jwt_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 32
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import secrets; print(secrets.token_hex(32))'
    else
        echo "ERROR: openssl or python3 is required to generate a JWT secret." >&2
        exit 1
    fi
}

generate_password() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c 'import secrets, string; alphabet = string.ascii_letters + string.digits; print("".join(secrets.choice(alphabet) for _ in range(24)))'
    elif command -v openssl >/dev/null 2>&1; then
        openssl rand -base64 24 | tr -dc 'A-Za-z0-9' | cut -c1-24
    else
        echo "ERROR: openssl or python3 is required to generate an admin password." >&2
        exit 1
    fi
}

if [[ ! -f .env ]]; then
    umask 077
    {
        echo "AIRFLOW_UID=$(id -u)"
        echo "FERNET_KEY=$(generate_fernet_key)"
        echo "AIRFLOW__API_AUTH__JWT_SECRET=$(generate_jwt_secret)"
        echo "_AIRFLOW_WWW_USER_USERNAME=${AIRFLOW_ADMIN_USERNAME:-airflow}"
        echo "_AIRFLOW_WWW_USER_PASSWORD=$(generate_password)"
        echo "AIRFLOW_IMAGE_NAME=airflow-totp:3.4.1"
    } > .env
    chmod 600 .env
    echo "Created .env with generated secrets (mode 600)."
else
    chmod 600 .env
    echo "Using existing .env (left untouched)."
fi

# Validate that required secrets are present before building/starting.
for key in FERNET_KEY AIRFLOW__API_AUTH__JWT_SECRET _AIRFLOW_WWW_USER_PASSWORD; do
    value="$(grep -E "^${key}=" .env | tail -n 1 | cut -d= -f2- || true)"
    if [[ -z "$value" ]]; then
        echo "ERROR: ${key} is empty in .env. Generate a value or recreate .env from .env.example." >&2
        exit 1
    fi
done

mkdir -p logs dags plugins config
if [[ ! -f config/webserver_config.py ]]; then
    echo "ERROR: config/webserver_config.py is missing; run setup.sh from the repository root." >&2
    exit 1
fi

docker compose build
docker compose up -d

echo
echo "Stack started. Open http://localhost:8080"
echo "Username and password are in .env (_AIRFLOW_WWW_USER_USERNAME / _AIRFLOW_WWW_USER_PASSWORD)."
echo "The first login will show a QR code to enroll Google Authenticator."
