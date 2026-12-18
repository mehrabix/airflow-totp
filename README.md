# Apache Airflow (local Docker Compose) with Google Authenticator TOTP

Local development setup based on the official Apache Airflow quick-start (Airflow 3.4.1 with CeleryExecutor, PostgreSQL 16, and Redis 7.2), extended with mandatory Google Authenticator (TOTP) two-factor authentication on every login/token path and the [DagSmith](https://dagsmith.com/) visual DAG editor plugin (`airflow-dagsmith`).

## Fresh setup

Requirements: Docker Engine with Docker Compose v2 (`docker compose version`), plus `python3` or `openssl` for secret generation.

```bash
git clone https://github.com/mehrabix/airflow-totp.git airflow
cd airflow
./setup.sh
```

`setup.sh`:

1. Creates `.env` with mode `600` containing freshly generated secrets:
   - `FERNET_KEY` (used to encrypt TOTP secrets at rest)
   - `AIRFLOW__API_AUTH__JWT_SECRET`
   - `_AIRFLOW_WWW_USER_PASSWORD` (random admin password)
   - `AIRFLOW_UID` set to your host user ID
2. Validates that required secrets are non-empty.
3. Builds the custom image (`airflow-totp:3.4.1`) and starts all services with `docker compose up -d`.

Existing `.env` files are left untouched by `setup.sh` so enrollments and sessions keep working. Never commit `.env`: it is ignored by `.gitignore`, and `.env.example` contains only blank secret placeholders.

### Manual setup (alternative)

```bash
cp .env.example .env
chmod 600 .env
# Fill in FERNET_KEY, AIRFLOW__API_AUTH__JWT_SECRET, and _AIRFLOW_WWW_USER_PASSWORD.
# Generate a Fernet key:
python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Generate a JWT secret:
openssl rand -hex 32
docker compose build
docker compose up -d
docker compose ps
```

Wait until the containers are healthy (`docker compose ps`).

## Access

- URL: http://localhost:8080
- Username and password: `_AIRFLOW_WWW_USER_USERNAME` / `_AIRFLOW_WWW_USER_PASSWORD` in `.env`
  (`setup.sh` defaults the username to `airflow` and generates a random password)
- Second factor: Google Authenticator (or any compatible TOTP app)

### First login (enrollment)

1. Open http://localhost:8080 and sign in with your username and password.
2. You are taken to a **Set up two-factor authentication** page showing a QR code.
3. Scan the QR code with Google Authenticator (or enter the displayed key manually).
4. Enter the 6-digit code from the app to finish signing in and enable TOTP.

No session or API token is issued until the code is verified. The same pending secret is reused if you restart setup before confirming.

### Later logins

After entering your password, enter the current 6-digit code from Google Authenticator.

Each code (time step) can only be used once. If you sign in again within the same 30-second window, wait for the next code. Failed code attempts are limited to 5 per pending login; the pending login expires after 5 minutes.

## API token authentication

All token-issuing endpoints require `totp_code` in addition to `username` and `password`:

```bash
curl -s -X POST http://localhost:8080/auth/token \
  -H 'Content-Type: application/json' \
  -d '{"username": "airflow", "password": "<from .env>", "totp_code": "123456"}'
```

The same applies to `/auth/token/cli` and the legacy `/auth/api/v1/security/login` endpoint. A request without a valid `totp_code` (or for a user who has not completed enrollment in the UI) is rejected with HTTP 401. A token cannot be obtained with a password alone.

## DagSmith visual DAG editor

[DagSmith](https://dagsmith.com/) is installed in the custom image as the pinned PyPI package `airflow-dagsmith==0.2.0` (`pip install airflow-dagsmith`). It registers itself through the `airflow.plugins` entry point — nothing is copied into `plugins/`.

After the stack is up and you have completed TOTP login:

- Open **DagSmith** in the Airflow navigation, or browse directly to [http://localhost:8080/plugin/dagsmith](http://localhost:8080/plugin/dagsmith).
- Edit DAGs visually or in the code editor, save versioned drafts to the metadata database, and deploy validated `.py` files into `dags/`.
- DagSmith creates/migrates its own `dagsmith_*` tables in the Airflow metadata database automatically on api-server startup.
- Deploy is enabled in `docker-compose.yaml` with `AIRFLOW__DAGSMITH__DEPLOY_ENABLED=True`, and the api-server has write access to the mounted `dags/` volume. The existing TOTP-enforcing auth manager/security manager gates all DagSmith routes through Airflow's Auth Manager, so the same TOTP login protects DagSmith.

Optional hardening via `.env` (comma-separated Airflow usernames; blank means no extra restriction beyond Airflow RBAC):

- `AIRFLOW__DAGSMITH__EDITORS` — users allowed to create/edit drafts.
- `AIRFLOW__DAGSMITH__DEPLOYERS` — users allowed to write `.py` files on Deploy.
- `AIRFLOW__DAGSMITH__ADMINS` — users allowed to manage DagSmith teams/settings.

Because deploying from DagSmith writes Python into the DAG bundle, enable it only with trusted admin access. See the [DagSmith security docs](https://dagsmith.com/docs/security).

## TOTP implementation

- All login paths are enforced: `/auth/login/` (web UI), `/auth/token`, `/auth/token/cli`, and legacy `/auth/api/v1/security/login`.
- Per-user secrets are stored in the metadata DB table `airflow_totp_enrollment`, encrypted with Airflow's `FERNET_KEY`. The table is created automatically on first use.
- Secrets are generated with `pyotp`; QR codes are rendered with `segno`.
- Codes are accepted within a ±1 time-step (30s) window and the matched time step is consumed atomically to prevent replay.
- Pending web logins expire after 5 minutes and allow at most 5 failed code attempts.
- Login views never call `login_user` until TOTP verification succeeds.
- This is implemented as a custom auth manager/security manager baked into a custom image (`airflow-totp:3.4.1`), built from `Dockerfile` with pinned `pyotp==2.12.5`, `segno==1.6.6`, and `airflow-dagsmith==0.2.0`.
- `docker-compose.yaml` requires `FERNET_KEY`, `AIRFLOW__API_AUTH__JWT_SECRET`, and `_AIRFLOW_WWW_USER_PASSWORD` from `.env`; there are no fallback default secrets.

## Tests / security tests

Run the full suite with:

```bash
./run-tests.sh
```

Or directly:

```bash
docker compose up -d --wait postgres
docker compose run --rm --no-deps \
  -v "$PWD:/repo:ro" -w /repo \
  airflow-apiserver \
  python -B -m unittest discover -s tests -v
```

The suite uses `unittest` inside the Airflow image. Store tests create and drop a temporary isolated PostgreSQL database, so the live `airflow` metadata database is never modified. Coverage includes:

- `tests/test_totp_store.py` — encrypted storage at rest, Fernet key handling, corrupt ciphertext rejection, provisioning URI/QR generation, ±1 step window, replay protection (including concurrency), per-user scoping.
- `tests/test_auth_manager.py` — API token auth manager requires valid credentials + TOTP for DB and LDAP, rejects malformed/missing codes, never bypasses TOTP via `super()`.
- `tests/test_legacy_api.py` — legacy `/api/v1/security/login` rejects non-JSON/invalid payloads, requires TOTP for DB and LDAP, strips `totp_code` before schema validation, issues refresh tokens only when requested.
- `tests/test_web_views.py` — password-only login never authenticates, pending login TTL and attempt limit, setup vs verify templates, wrong/valid codes, replay, `next` URL handling, inactive/missing user handling.
- `tests/test_security_config.py` — Compose enforces the custom auth manager on all Airflow services, no insecure secret defaults, Dockerfile pins dependencies (including `airflow-dagsmith==0.2.0`), DagSmith integration is configured in Compose/.env.example, ignore files protect `.env`/logs/generated config, `.env.example` has no secrets, live secrets are not leaked into repo files, scripts are executable/syntax-valid.

## Common commands

Run these from the repository root:

```bash
docker desktop start          # start Docker Desktop engine if it is not running
docker compose build          # rebuild custom image after changing totp_auth/
docker compose up -d          # start/update all Airflow services
docker compose ps             # check container health
docker compose logs -f        # follow logs
docker compose down           # stop services (keeps database volumes)
docker compose down --volumes # stop and delete database data (also deletes TOTP enrollments)
./airflow.sh version          # run an Airflow CLI command
```

## Reset TOTP for a user

To re-enroll (for example, after losing the phone), delete the user's enrollment and invalidate existing sessions/JWT tokens, then sign in again to get a new QR code:

```bash
docker compose exec postgres psql -U airflow -d airflow -c \
  "DELETE FROM airflow_totp_enrollment WHERE user_id = (SELECT id FROM ab_user WHERE username = 'airflow');" \
  -c "DELETE FROM session;" \
  -c "UPDATE ab_user SET token_generation = token_generation + 1;"
```

Keep `.env`'s `FERNET_KEY` stable: if it changes, stored secrets can no longer be decrypted and all enrollments must be deleted and recreated.

## Directories and files

- `dags/` — put your DAG files here
- `logs/` — task and scheduler logs (ignored by git/Docker)
- `plugins/` — custom plugins
- `config/` — Airflow configuration (`webserver_config.py` is tracked; generated `airflow.cfg` is ignored)
- `totp_auth/` — custom TOTP auth manager, security manager, login views, legacy API, encrypted store, and templates
- `tests/` — unit/security test suite
- `Dockerfile` — extends `apache/airflow:3.4.1` with pinned `pyotp`, `segno`, `airflow-dagsmith`, and copies `totp_auth`
- `docker-compose.yaml` — Airflow, PostgreSQL, and Redis services with custom auth manager configured
- `setup.sh` — first-run secret generation, build, and startup
- `run-tests.sh` — runs the test suite in the Airflow container
- `.env.example` — template for `.env` with blank secret fields (never put real secrets here)
- `.gitignore` / `.dockerignore` — keep `.env`, logs, and generated config out of git and the image build context

## Notes

- This is the official quick-start configuration intended for local development, not production.
- `docker-compose.yaml` was adjusted to give health checks a 30s timeout, 10 retries, and a 60s start period because the CLI-based checks take longer than 10s on some machines.
- The Compose file builds the custom image, sets `AIRFLOW__CORE__AUTH_MANAGER` to `totp_auth.auth_manager.TotpFabAuthManager`, and points `AIRFLOW__FAB__CONFIG_FILE` at `/opt/airflow/config/webserver_config.py`.
- Example DAGs are loaded (`AIRFLOW__CORE__LOAD_EXAMPLES=true`) and paused by default. Paused DAGs do not process queued runs until unpaused.

## Related repositories

- [`airflow-totp-k8s`](https://github.com/mehrabix/airflow-totp-k8s) — Kubernetes Airflow deployment with official Helm chart, TOTP, DagSmith, and git-synced Horizon DAGs.
- [`airflow-horizon`](https://github.com/mehrabix/airflow-horizon) — 141 VMware Horizon Airflow/DagSmith workflow DAGs with generated parameter forms.
- [`argo-workflows-client-auth`](https://github.com/mehrabix/argo-workflows-client-auth) — Argo Workflows deployment with ServiceAccount client access-token authentication.
- [`argo-workflows-keycloak-totp`](https://github.com/mehrabix/argo-workflows-keycloak-totp) — Argo Workflows with Keycloak OIDC SSO and mandatory Google Authenticator TOTP; syncs the Argo Horizon templates from Git.
- [`argo-horizon-workflows`](https://github.com/mehrabix/argo-horizon-workflows) — 141 VMware Horizon Argo `WorkflowTemplate`s with generated parameter forms.
