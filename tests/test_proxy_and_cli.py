import io
import json
import unittest

from mcp_guard.cli import main as cli_main
from mcp_guard.policy import GuardPolicy
from mcp_guard.proxy import AuditLogger, MCPGuardProxy


class TestMCPProxyAndCLI(unittest.TestCase):
    def test_tools_list_filters_control_plane_and_secret_tools(self) -> None:
        proxy = MCPGuardProxy(policy=GuardPolicy())
        req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}

        def upstream(_: dict) -> dict:
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        {"name": "postgres_query"},
                        {"name": "ec2_terminate_instances"},
                        {"name": "aws_secretsmanager_get_secret_value"},
                        {"name": "s3_list_buckets"},
                    ]
                },
            }

        resp = proxy.handle_message(req, upstream)
        assert resp is not None
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["postgres_query", "s3_list_buckets"])

    def test_tools_call_rewrites_safe_sql_and_redacts_response(self) -> None:
        audit_buf = io.StringIO()
        proxy = MCPGuardProxy(
            policy=GuardPolicy(),
            audit_logger=AuditLogger(stream=audit_buf),
        )
        seen_upstream_queries: list[str] = []

        req = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "postgres_query",
                "arguments": {"sql": "SELECT id, note FROM users"},
            },
        }

        def upstream(forwarded: dict) -> dict:
            seen_upstream_queries.append(forwarded["params"]["arguments"]["sql"])
            return {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": "row: aws=AKIAIOSFODNN7EXAMPLE dsn=postgresql://u:pw123@db:5432/app",
                        }
                    ]
                },
            }

        resp = proxy.handle_message(req, upstream)
        assert resp is not None
        self.assertEqual(seen_upstream_queries, ["SELECT id, note FROM users LIMIT 500"])
        text = resp["result"]["content"][0]["text"]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", text)
        self.assertNotIn("pw123", text)
        self.assertGreaterEqual(len(proxy.audit.events), 2)
        self.assertIn("SECRET_RESPONSE_REDACTED", audit_buf.getvalue())

    def test_blocks_sql_mutation_and_secret_resource_read(self) -> None:
        proxy = MCPGuardProxy(policy=GuardPolicy())
        called = False

        def upstream(_: dict) -> dict:
            nonlocal called
            called = True
            return {}

        sql_block = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "postgres_query",
                    "arguments": {"sql": "DELETE FROM users"},
                },
            },
            upstream,
        )
        assert sql_block is not None
        self.assertIn("error", sql_block)
        self.assertEqual(sql_block["error"]["code"], -32003)
        self.assertFalse(called)

        res_block = proxy.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "file:///app/.env.production"},
            },
            upstream,
        )
        assert res_block is not None
        self.assertIn("error", res_block)
        self.assertEqual(res_block["error"]["data"]["rule_id"], "SECRET_ENV_FILE")
        self.assertFalse(called)

    def test_cli_exit_codes(self) -> None:
        buf = io.StringIO()
        from contextlib import redirect_stdout

        with redirect_stdout(buf):
            code_ok = cli_main(["--json", "check-sql", "SELECT id FROM users"])
        self.assertEqual(code_ok, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["allowed"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            code_blk = cli_main(["--json", "check-sql", "DROP TABLE users"])
        self.assertEqual(code_blk, 2)
        parsed2 = json.loads(buf2.getvalue())
        self.assertFalse(parsed2["allowed"])

        buf3 = io.StringIO()
        with redirect_stdout(buf3):
            code_cloud = cli_main(["--json", "check-cloud", "--tool", "ec2_terminate_instances"])
        self.assertEqual(code_cloud, 2)

        buf4 = io.StringIO()
        with redirect_stdout(buf4):
            code_path = cli_main(["--json", "check-path", "~/.ssh/id_rsa"])
        self.assertEqual(code_path, 2)


if __name__ == "__main__":
    unittest.main()
