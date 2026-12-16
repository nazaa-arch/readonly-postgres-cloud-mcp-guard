import unittest

from mcp_guard.cloud_guard import evaluate_cloud_tool
from mcp_guard.policy import GuardPolicy


class TestCloudGuard(unittest.TestCase):
    def test_allows_readonly_data_and_metadata_tools(self) -> None:
        for tool in (
            "postgres_query",
            "pg_list_tables",
            "aws_describe_instances",
            "s3_list_buckets",
            "s3_get_object",
            "gcp_compute_list",
            "k8s_get_pods",
            "cloudwatch_get_metric_data",
            "rds_describe_db_clusters",
        ):
            with self.subTest(tool=tool):
                res = evaluate_cloud_tool(tool, {})
                self.assertTrue(res.allowed, f"Expected {tool} to be allowed: {res.reason}")
                self.assertEqual(res.plane, "data_plane")

    def test_blocks_control_plane_mutations(self) -> None:
        for tool in (
            "ec2_terminate_instances",
            "s3_delete_object",
            "s3_put_object",
            "rds_modify_db_instance",
            "iam_create_user",
            "k8s_apply_manifest",
            "terraform_destroy",
            "lambda_invoke_function",
            "ec2_run_command",
        ):
            with self.subTest(tool=tool):
                res = evaluate_cloud_tool(tool, {})
                self.assertFalse(res.allowed, f"Expected {tool} to be blocked")
                self.assertEqual(res.plane, "control_plane")

    def test_blocks_secret_boundary_tools(self) -> None:
        for tool in (
            "aws_secretsmanager_get_secret_value",
            "ssm_get_parameter",
            "kms_decrypt",
            "sts_assume_role",
            "iam_create_access_key",
        ):
            with self.subTest(tool=tool):
                res = evaluate_cloud_tool(tool, {})
                self.assertFalse(res.allowed)
                self.assertEqual(res.plane, "secret_boundary")

    def test_blocks_mutating_http_method_or_readonly_override_in_args(self) -> None:
        res_http = evaluate_cloud_tool("cloud_api_get", {"method": "DELETE"})
        self.assertFalse(res_http.allowed)
        self.assertEqual(res_http.rule_id, "CLOUD_MUTATING_HTTP_METHOD")

        res_ro = evaluate_cloud_tool("postgres_query", {"read_only": False})
        self.assertFalse(res_ro.allowed)
        self.assertEqual(res_ro.rule_id, "CLOUD_READONLY_OVERRIDE_BLOCKED")

    def test_fail_closed_on_unknown_verb(self) -> None:
        res = evaluate_cloud_tool("mystery_cloud_action", {})
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "CLOUD_UNKNOWN_TOOL_BLOCKED")

    def test_explicit_allowlist_and_denylist_precedence(self) -> None:
        policy = GuardPolicy(
            allowed_cloud_tools=("custom_telemetry_*",),
            blocked_cloud_tools=("s3_get_object",),
        )
        self.assertTrue(evaluate_cloud_tool("custom_telemetry_ping", {}, policy).allowed)
        self.assertFalse(evaluate_cloud_tool("s3_get_object", {}, policy).allowed)


if __name__ == "__main__":
    unittest.main()
