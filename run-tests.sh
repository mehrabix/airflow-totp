#!/usr/bin/env bash
# Run the TOTP unit/security test suite inside the Airflow image.
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

# The store tests create and drop an isolated temporary database in the
# PostgreSQL service, so make sure it is running and healthy.
docker compose up -d --wait postgres >/dev/null

docker compose run --rm --no-deps \
    -v "$PROJECT_DIR:/repo:ro" \
    -w /repo \
    airflow-apiserver \
    python -B -m unittest discover -s tests -v
