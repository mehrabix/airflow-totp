"""Static/security checks for the Docker, Compose, auth wiring, and repo hygiene."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import unittest
from pathlib import Path

import yaml

from airflow.providers.fab.auth_manager.fab_auth_manager import FabAuthManager
from airflow.providers.fab.auth_manager.security_manager.override import (
    FabAirflowSecurityManagerOverride,
)
from airflow.providers.fab.auth_manager.views.auth_login import CustomAuthDBView
from flask_appbuilder.security.api import SecurityApi

from totp_auth.auth_manager import TotpFabAuthManager
from totp_auth.legacy_api import TotpSecurityApi
from totp_auth.security_manager import TotpSecurityManager
from totp_auth.views import TotpAuthDBView

ROOT = Path(__file__).resolve().parents[1]
SENSITIVE_ENV_KEYS = (
    "FERNET_KEY",
    "AIRFLOW__API_AUTH__JWT_SECRET",
    "_AIRFLOW_WWW_USER_PASSWORD",
)
AIRFLOW_SERVICES = (
    "airflow-apiserver",
    "airflow-scheduler",
    "airflow-dag-processor",
    "airflow-worker",
    "airflow-triggerer",
    "airflow-init",
)


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


class SecurityConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose_text = (ROOT / "docker-compose.yaml").read_text()
        cls.compose = yaml.safe_load(cls.compose_text)
        cls.services = cls.compose["services"]
        cls.dockerfile_text = (ROOT / "Dockerfile").read_text()
        cls.webserver_config_text = (ROOT / "config" / "webserver_config.py").read_text()

    def test_compose_builds_and_uses_custom_image(self):
        for service_name in AIRFLOW_SERVICES:
            with self.subTest(service=service_name):
                service = self.services[service_name]
                self.assertEqual(service.get("build"), ".")
                self.assertIn("AIRFLOW_IMAGE_NAME", service.get("image", ""))
        self.assertEqual(
            self.compose["services"]["postgres"]["image"], "postgres:16"
        )

    def test_all_airflow_services_enforce_custom_auth_manager(self):
        for service_name in AIRFLOW_SERVICES:
            with self.subTest(service=service_name):
                env = self.services[service_name]["environment"]
                self.assertEqual(
                    env.get("AIRFLOW__CORE__AUTH_MANAGER"),
                    "totp_auth.auth_manager.TotpFabAuthManager",
                )
                self.assertEqual(
                    env.get("AIRFLOW__FAB__CONFIG_FILE"),
                    "/opt/airflow/config/webserver_config.py",
                )
                self.assertEqual(env.get("AIRFLOW__CORE__FERNET_KEY"), "${FERNET_KEY}")

    def test_compose_requires_secrets_without_insecure_defaults(self):
        env = self.services["airflow-apiserver"]["environment"]
        self.assertEqual(
            env.get("AIRFLOW__API_AUTH__JWT_SECRET"),
            "${AIRFLOW__API_AUTH__JWT_SECRET}",
        )
        init_env = self.services["airflow-init"]["environment"]
        self.assertEqual(
            init_env.get("_AIRFLOW_WWW_USER_PASSWORD"),
            "${_AIRFLOW_WWW_USER_PASSWORD}",
        )
        self.assertNotIn("airflow_jwt_secret", self.compose_text)
        self.assertNotIn("_AIRFLOW_WWW_USER_PASSWORD:-", self.compose_text)
        self.assertNotIn("AIRFLOW__API_AUTH__JWT_SECRET:-", self.compose_text)

    def test_webserver_config_and_security_manager_wiring(self):
        self.assertIn(
            "from totp_auth.security_manager import TotpSecurityManager",
            self.webserver_config_text,
        )
        self.assertIn(
            "SECURITY_MANAGER_CLASS = TotpSecurityManager",
            self.webserver_config_text,
        )
        self.assertTrue(issubclass(TotpSecurityManager, FabAirflowSecurityManagerOverride))
        self.assertIs(TotpSecurityManager.authdbview, TotpAuthDBView)
        self.assertIs(TotpSecurityManager.security_api, TotpSecurityApi)

    def test_custom_auth_classes_override_upstream_implementations(self):
        self.assertTrue(issubclass(TotpAuthDBView, CustomAuthDBView))
        self.assertIn("login", TotpAuthDBView.__dict__)
        self.assertIn("totp", TotpAuthDBView.__dict__)
        self.assertTrue(issubclass(TotpSecurityApi, SecurityApi))
        self.assertIn("login", TotpSecurityApi.__dict__)
        self.assertTrue(issubclass(TotpFabAuthManager, FabAuthManager))
        self.assertIn("create_token", TotpFabAuthManager.__dict__)
        self.assertIsNot(TotpFabAuthManager.create_token, FabAuthManager.create_token)

    def test_dockerfile_pins_dependencies_and_copies_totp_package(self):
        lines = [
            line.strip()
            for line in self.dockerfile_text.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertIn("FROM apache/airflow:3.4.1", lines)
        self.assertIn("USER airflow", lines)
        self.assertIn(
            "COPY --chown=airflow:root totp_auth /opt/airflow/totp_auth", lines
        )
        self.assertIn("ENV PYTHONPATH=/opt/airflow", lines)
        run_lines = [line for line in lines if line.startswith("RUN ")]
        self.assertTrue(
            any(
                "pyotp==2.12.5" in line and "segno==1.6.6" in line
                for line in run_lines
            ),
            run_lines,
        )
        self.assertTrue(
            any("airflow-dagsmith==0.2.0" in line for line in run_lines),
            run_lines,
        )
        self.assertNotIn(".env", self.dockerfile_text)

    def test_dagsmith_integration_is_configured(self):
        for service_name in AIRFLOW_SERVICES:
            with self.subTest(service=service_name):
                env = self.services[service_name]["environment"]
                self.assertEqual(
                    env.get("AIRFLOW__DAGSMITH__DEPLOY_ENABLED"),
                    "${AIRFLOW__DAGSMITH__DEPLOY_ENABLED:-True}",
                )
                for key in (
                    "AIRFLOW__DAGSMITH__EDITORS",
                    "AIRFLOW__DAGSMITH__DEPLOYERS",
                    "AIRFLOW__DAGSMITH__ADMINS",
                ):
                    self.assertIn(key, env)
        env_example = parse_env_file(ROOT / ".env.example")
        self.assertEqual(env_example.get("AIRFLOW__DAGSMITH__DEPLOY_ENABLED"), "True")
        self.assertIn("AIRFLOW__DAGSMITH__DEPLOYERS", env_example)

    def test_ignore_files_exclude_secrets_and_generated_state(self):
        gitignore_lines = {
            line.strip()
            for line in (ROOT / ".gitignore").read_text().splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for expected in (
            ".env",
            "!.env.example",
            "logs/",
            "config/airflow.cfg",
            "__pycache__/",
            "*.py[cod]",
        ):
            self.assertIn(expected, gitignore_lines)
        self.assertNotIn(".env.example", gitignore_lines)

        dockerignore_lines = {
            line.strip()
            for line in (ROOT / ".dockerignore").read_text().splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for expected in (".env", "logs", "config/airflow.cfg", "**/__pycache__"):
            self.assertIn(expected, dockerignore_lines)

    def test_env_example_contains_no_secrets_and_documents_required_keys(self):
        env_example_path = ROOT / ".env.example"
        self.assertTrue(env_example_path.exists())
        example = parse_env_file(env_example_path)
        for key in (
            "AIRFLOW_UID",
            "FERNET_KEY",
            "AIRFLOW__API_AUTH__JWT_SECRET",
            "_AIRFLOW_WWW_USER_USERNAME",
            "_AIRFLOW_WWW_USER_PASSWORD",
            "AIRFLOW_IMAGE_NAME",
        ):
            self.assertIn(key, example)
        for key in SENSITIVE_ENV_KEYS:
            self.assertEqual(example[key], "", f"{key} must be blank in .env.example")
        self.assertEqual(example["AIRFLOW_IMAGE_NAME"], "airflow-totp:3.4.1")

        live_env_path = ROOT / ".env"
        if live_env_path.exists():
            live = parse_env_file(live_env_path)
            example_text = env_example_path.read_text()
            for key in SENSITIVE_ENV_KEYS:
                value = live.get(key, "")
                self.assertNotEqual(example.get(key), value)
                # High-entropy live secrets must never appear anywhere in .env.example.
                if len(value) >= 12:
                    self.assertNotIn(value, example_text)
            mode = stat.S_IMODE(os.stat(live_env_path).st_mode)
            self.assertEqual(mode, 0o600, "Live .env must not be group/world readable")

    def test_live_secrets_are_not_leaked_into_repository_files(self):
        live_env_path = ROOT / ".env"
        if not live_env_path.exists():
            self.skipTest("No local .env present")
        live = parse_env_file(live_env_path)
        secrets = [live.get(key, "") for key in SENSITIVE_ENV_KEYS]
        # Ignore short/trivial values (e.g. the default local username/password
        # "airflow") that legitimately appear in documentation and config names.
        secrets = [value for value in secrets if len(value) >= 12]
        if not secrets:
            self.skipTest("No sensitive values in local .env")

        excluded_dirs = {".git", "logs", "__pycache__", ".venv", ".pytest_cache"}
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(ROOT)
            if path == live_env_path or path == ROOT / "config" / "airflow.cfg":
                continue
            if any(part in excluded_dirs for part in relative.parts):
                continue
            if "airflow-totp" in path.name:
                continue
            try:
                content = path.read_text(errors="ignore")
            except OSError:
                continue
            for secret in secrets:
                self.assertNotIn(
                    secret,
                    content,
                    f"Live secret found in repository file {relative}",
                )

    def test_totp_templates_keep_secret_out_of_verify_page(self):
        setup = (ROOT / "totp_auth" / "templates" / "totp_setup.html").read_text()
        verify = (ROOT / "totp_auth" / "templates" / "totp_verify.html").read_text()
        self.assertIn("{{ qr_svg | safe }}", setup)
        self.assertIn("{{ secret }}", setup)
        self.assertIn("TotpAuthDBView.totp", setup)
        self.assertIn("TotpAuthDBView.totp", verify)
        self.assertNotIn("qr_svg", verify)
        self.assertNotIn("provisioning_uri", verify)
        self.assertNotIn("{{ secret", verify)
        self.assertNotIn("{{ secret | safe }}", setup)

    def test_setup_and_test_scripts_are_safe_and_executable(self):
        setup_path = ROOT / "setup.sh"
        tests_path = ROOT / "run-tests.sh"
        for script in (setup_path, tests_path):
            self.assertTrue(script.exists(), script)
            self.assertTrue(os.access(script, os.X_OK), f"{script.name} must be executable")
            check = subprocess.run(
                ["bash", "-n", str(script)], capture_output=True, text=True
            )
            self.assertEqual(check.returncode, 0, check.stderr)

        setup_text = setup_path.read_text()
        self.assertIn("umask 077", setup_text)
        self.assertIn("chmod 600 .env", setup_text)
        self.assertIn("docker compose build", setup_text)
        self.assertIn("docker compose up -d", setup_text)
        self.assertIn("AIRFLOW__API_AUTH__JWT_SECRET", setup_text)

        self.assertIn("unittest discover -s tests", tests_path.read_text())
        self.assertRegex(
            tests_path.read_text(), re.compile(r"docker compose run .*--no-deps", re.S)
        )


if __name__ == "__main__":
    unittest.main()
