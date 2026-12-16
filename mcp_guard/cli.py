"""Command-line interface for readonly-postgres-cloud-mcp-guard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from .cloud_guard import evaluate_cloud_tool
from .policy import Decision, GuardPolicy
from .proxy import MCPGuardProxy, run_stdio_proxy
from .secret_guard import check_path_access, scan_and_redact
from .sql_guard import validate_postgres_dsn, validate_sql


def _print_decision(decision: Decision, as_json: bool) -> int:
    if as_json:
        print(json.dumps(decision.to_dict(), indent=2))
    else:
        status = "ALLOW" if decision.allowed else "BLOCK"
        print(f"[{status}] ({decision.rule_id} | {decision.plane}) {decision.reason}")
        if decision.sanitized_value and decision.sanitized_value != "":
            print(f"Sanitized: {decision.sanitized_value}")
        for w in decision.warnings:
            print(f"Warning: {w}")
    return 0 if decision.allowed else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp_guard",
        description="Read-Only Postgres & Cloud MCP Guardrail Wrapper CLI",
    )
    parser.add_argument(
        "--policy",
        help="Optional path to a JSON GuardPolicy file.",
        default=None,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_sql = sub.add_parser("check-sql", help="Validate a PostgreSQL SQL query.")
    p_sql.add_argument("sql", help="SQL query string to inspect.")

    p_dsn = sub.add_parser("check-dsn", help="Validate a PostgreSQL DSN for secret leaks.")
    p_dsn.add_argument("dsn", help="PostgreSQL connection string.")

    p_cloud = sub.add_parser("check-cloud", help="Evaluate a cloud/infra MCP tool call.")
    p_cloud.add_argument("--tool", required=True, help="MCP tool name.")
    p_cloud.add_argument(
        "--args",
        default="{}",
        help="JSON object of tool arguments (default: '{}').",
    )

    p_path = sub.add_parser("check-path", help="Check a file path or URI for local secrets.")
    p_path.add_argument("path", help="File path or file:// URI.")

    p_redact = sub.add_parser("redact", help="Scan and redact secrets from text.")
    p_redact.add_argument("text", help="Text payload to sanitize.")

    p_mcp = sub.add_parser("evaluate-mcp", help="Evaluate a raw JSON-RPC 2.0 MCP request.")
    p_mcp.add_argument("request_json", help="JSON-RPC 2.0 request string.")

    p_proxy = sub.add_parser(
        "proxy",
        help="Run the live MCP JSON-RPC stdio guardrail proxy around an upstream server.",
    )
    p_proxy.add_argument(
        "upstream_cmd",
        nargs=argparse.REMAINDER,
        help="Upstream MCP command (prefix with --).",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    policy = GuardPolicy.from_json_file(args.policy) if args.policy else GuardPolicy()

    if args.command == "check-sql":
        return _print_decision(validate_sql(args.sql, policy=policy), args.json)

    if args.command == "check-dsn":
        return _print_decision(validate_postgres_dsn(args.dsn), args.json)

    if args.command == "check-cloud":
        try:
            parsed_args = json.loads(args.args)
            if not isinstance(parsed_args, dict):
                raise ValueError("--args must be a JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"Invalid --args JSON: {exc}", file=sys.stderr)
            return 1
        return _print_decision(
            evaluate_cloud_tool(args.tool, arguments=parsed_args, policy=policy),
            args.json,
        )

    if args.command == "check-path":
        return _print_decision(check_path_access(args.path, policy=policy), args.json)

    if args.command == "redact":
        cleaned, findings = scan_and_redact(args.text)
        if args.json:
            print(
                json.dumps(
                    {
                        "redacted_text": cleaned,
                        "findings": [
                            {"kind": f.kind, "match_preview": f.match_preview}
                            for f in findings
                        ],
                    },
                    indent=2,
                )
            )
        else:
            print(cleaned)
            if findings:
                print(
                    f"Redacted {len(findings)} secret(s): "
                    + ", ".join(sorted({f.kind for f in findings})),
                    file=sys.stderr,
                )
        return 0

    if args.command == "evaluate-mcp":
        try:
            req = json.loads(args.request_json)
            if not isinstance(req, dict):
                raise ValueError("MCP request must be a JSON object")
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"Invalid JSON-RPC request: {exc}", file=sys.stderr)
            return 1

        proxy = MCPGuardProxy(policy=policy)
        forwarded, blocked_resp, decision = proxy.evaluate_request(req)
        if args.json:
            print(
                json.dumps(
                    {
                        "decision": decision.to_dict(),
                        "forwarded_request": forwarded,
                        "blocked_response": blocked_resp,
                    },
                    indent=2,
                )
            )
            return 0 if decision.allowed else 2
        return _print_decision(decision, False)

    if args.command == "proxy":
        cmd = list(args.upstream_cmd)
        if cmd and cmd[0] == "--":
            cmd = cmd[1:]
        if not cmd:
            print("Usage: python -m mcp_guard proxy -- <upstream_cmd...>", file=sys.stderr)
            return 1
        return run_stdio_proxy(cmd, policy=policy)

    return 1
