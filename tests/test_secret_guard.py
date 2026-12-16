import unittest

from mcp_guard.policy import GuardPolicy
from mcp_guard.secret_guard import (
    check_path_access,
    redact_json_value,
    scan_and_redact,
    scan_arguments_for_leaks,
)


class TestSecretGuard(unittest.TestCase):
    def test_blocks_env_and_credential_files(self) -> None:
        blocked_paths = [
            ".env",
            "/app/.env.production",
            "file:///home/dev/project/.env.local",
            "~/.ssh/id_rsa",
            "~/.aws/credentials",
            "/Users/naza/.kube/config",
            "C:\\Users\\naza\\.aws\\credentials",
            "/var/run/.pgpass",
            "certs/server.pem",
            "keys/private.key",
            "infra/terraform.tfstate",
            "gcp/service-account-prod.json",
            "../../etc/passwd",
        ]
        for path in blocked_paths:
            with self.subTest(path=path):
                decision = check_path_access(path)
                self.assertFalse(decision.allowed, f"Expected block for {path}")

    def test_allows_safe_project_paths_and_env_examples(self) -> None:
        for path in (
            "src/app/page.tsx",
            ".env.example",
            "docs/architecture.md",
            "sql/readonly_report.sql",
        ):
            with self.subTest(path=path):
                decision = check_path_access(path)
                self.assertTrue(decision.allowed, f"Expected allow for {path}")

    def test_workspace_root_containment(self) -> None:
        policy = GuardPolicy(allowed_workspace_roots=("/srv/workspace/app",))
        outside = check_path_access("/etc/hosts", policy=policy)
        self.assertFalse(outside.allowed)
        self.assertEqual(outside.rule_id, "SECRET_OUTSIDE_WORKSPACE")

    def test_redacts_common_credentials(self) -> None:
        raw = (
            "DSN=postgresql://app:SuperSecret99@db.prod.local:5432/app "
            "AWS=AKIAIOSFODNN7EXAMPLE "
            "GH=ghp_1234567890abcdef1234567890abcdef1234 "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def"
        )
        cleaned, findings = scan_and_redact(raw)
        self.assertNotIn("SuperSecret99", cleaned)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", cleaned)
        self.assertNotIn("ghp_1234567890abcdef1234567890abcdef1234", cleaned)
        self.assertNotIn("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", cleaned)
        self.assertGreaterEqual(len(findings), 4)

    def test_redact_json_value_recursively(self) -> None:
        payload = {
            "rows": [
                {"note": "key=AKIAIOSFODNN7EXAMPLE"},
                {"conn": "postgres://ro:myPass123@localhost:5432/db"},
            ]
        }
        cleaned, findings = redact_json_value(payload)
        self.assertEqual(len(findings), 2)
        self.assertIn("[REDACTED_AWS_KEY_ID]", cleaned["rows"][0]["note"])
        self.assertIn("[REDACTED]", cleaned["rows"][1]["conn"])
        self.assertNotIn("myPass123", cleaned["rows"][1]["conn"])

    def test_scan_arguments_blocks_nested_secret_paths_and_tokens(self) -> None:
        bad_path_args = {"options": {"file_path": "/app/.env"}}
        self.assertFalse(scan_arguments_for_leaks(bad_path_args).allowed)

        bad_token_args = {"header": "Authorization: Bearer supersecret_token_value_123"}
        self.assertFalse(scan_arguments_for_leaks(bad_token_args).allowed)

        safe_args = {"table": "orders", "schema": "public"}
        self.assertTrue(scan_arguments_for_leaks(safe_args).allowed)


if __name__ == "__main__":
    unittest.main()
