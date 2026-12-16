"""JSON-RPC 2.0 MCP guardrail proxy with control-plane isolation and audit logging."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TextIO

from .cloud_guard import evaluate_cloud_tool
from .policy import Decision, GuardPolicy
from .secret_guard import check_path_access, redact_json_value, scan_arguments_for_leaks
from .sql_guard import validate_postgres_dsn, validate_sql

SQL_TOOL_HINTS: tuple[str, ...] = (
    "postgres",
    "pg_",
    "sql",
    "query",
    "database",
    "db_",
)

SQL_ARG_KEYS: tuple[str, ...] = ("sql", "query", "statement", "command")
DSN_ARG_KEYS: tuple[str, ...] = ("dsn", "connection_string", "database_url", "uri")


@dataclass(frozen=True)
class AuditEvent:
    """Structured audit log entry for every evaluated MCP operation."""

    timestamp: str
    method: str
    tool_or_resource: str
    allowed: bool
    rule_id: str
    plane: str
    reason: str
    redactions: int = 0

    def to_json(self) -> str:
        return json.dumps(asdict(self), separators=(",", ":"))


class AuditLogger:
    """Records structured JSONL audit events to memory and optionally a file/stream."""

    def __init__(
        self,
        log_path: str | Path | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self.log_path = Path(log_path) if log_path else None
        self.stream = stream
        self.events: list[AuditEvent] = []

    def record(self, event: AuditEvent) -> None:
        self.events.append(event)
        line = event.to_json()
        if self.stream is not None:
            self.stream.write(line + "\n")
            self.stream.flush()
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_sql_tool(tool_name: str, arguments: dict[str, Any]) -> bool:
    lowered = tool_name.lower()
    if any(hint in lowered for hint in SQL_TOOL_HINTS):
        return True
    return any(k in arguments for k in ("sql", "query", "statement"))


def _jsonrpc_blocked_response(req_id: Any, decision: Decision) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {
            "code": -32003,
            "message": f"Blocked by MCP Guard ({decision.rule_id}): {decision.reason}",
            "data": decision.to_dict(),
        },
    }


class MCPGuardProxy:
    """Evaluates, rewrites, filters, and redacts MCP JSON-RPC 2.0 traffic."""

    def __init__(
        self,
        policy: GuardPolicy | None = None,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        self.policy = policy or GuardPolicy()
        self.audit = audit_logger or AuditLogger(log_path=self.policy.audit_log_path)

    def _log(
        self,
        method: str,
        target: str,
        decision: Decision,
        redactions: int = 0,
    ) -> None:
        self.audit.record(
            AuditEvent(
                timestamp=_utc_now(),
                method=method,
                tool_or_resource=target,
                allowed=decision.allowed,
                rule_id=decision.rule_id,
                plane=decision.plane,
                reason=decision.reason,
                redactions=redactions,
            )
        )

    def evaluate_request(
        self, request: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None, Decision]:
        """Evaluate an inbound MCP JSON-RPC request.

        Returns (sanitized_request_or_none, blocked_response_or_none, decision).
        """
        method = str(request.get("method", ""))
        req_id = request.get("id")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            params = {}

        # Lifecycle & discovery methods
        if method in (
            "initialize",
            "notifications/initialized",
            "ping",
            "tools/list",
            "resources/list",
            "prompts/list",
        ):
            decision = Decision(
                allowed=True,
                reason=f"MCP protocol method '{method}' allowed.",
                rule_id="MCP_PROTOCOL_ALLOW",
                plane="data_plane",
            )
            self._log(method, method, decision)
            return copy.deepcopy(request), None, decision

        # Resource reads: enforce local secret/config file isolation
        if method == "resources/read":
            uri = str(params.get("uri", ""))
            decision = check_path_access(uri, policy=self.policy)
            self._log(method, uri, decision)
            if not decision.allowed:
                resp = _jsonrpc_blocked_response(req_id, decision) if req_id is not None else None
                return None, resp, decision
            return copy.deepcopy(request), None, decision

        # Tool calls: secret check -> DSN check -> SQL check -> Cloud control-plane check
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            raw_args = params.get("arguments") or {}
            arguments = copy.deepcopy(raw_args) if isinstance(raw_args, dict) else {}

            # 1. Local secret & path leak check across all arguments
            secret_decision = scan_arguments_for_leaks(arguments, policy=self.policy)
            if not secret_decision.allowed:
                self._log(method, tool_name, secret_decision)
                resp = (
                    _jsonrpc_blocked_response(req_id, secret_decision)
                    if req_id is not None
                    else None
                )
                return None, resp, secret_decision

            # 2. DSN check if any connection string argument is present
            for dsn_key in DSN_ARG_KEYS:
                if dsn_key in arguments and isinstance(arguments[dsn_key], str):
                    dsn_decision = validate_postgres_dsn(arguments[dsn_key])
                    if not dsn_decision.allowed:
                        self._log(method, tool_name, dsn_decision)
                        resp = (
                            _jsonrpc_blocked_response(req_id, dsn_decision)
                            if req_id is not None
                            else None
                        )
                        return None, resp, dsn_decision

            # 3. Cloud / control-plane isolation check
            cloud_decision = evaluate_cloud_tool(
                tool_name, arguments=arguments, policy=self.policy
            )
            if not cloud_decision.allowed:
                self._log(method, tool_name, cloud_decision)
                resp = (
                    _jsonrpc_blocked_response(req_id, cloud_decision)
                    if req_id is not None
                    else None
                )
                return None, resp, cloud_decision

            # 4. SQL read-only guardrail if SQL tool or SQL payload detected
            if _is_sql_tool(tool_name, arguments):
                for sql_key in SQL_ARG_KEYS:
                    if sql_key in arguments and isinstance(arguments[sql_key], str):
                        sql_decision = validate_sql(arguments[sql_key], policy=self.policy)
                        if not sql_decision.allowed:
                            self._log(method, tool_name, sql_decision)
                            resp = (
                                _jsonrpc_blocked_response(req_id, sql_decision)
                                if req_id is not None
                                else None
                            )
                            return None, resp, sql_decision
                        if sql_decision.sanitized_value is not None:
                            arguments[sql_key] = sql_decision.sanitized_value
                        self._log(method, tool_name, sql_decision)
                        sanitized_req = copy.deepcopy(request)
                        sanitized_req.setdefault("params", {})["arguments"] = arguments
                        return sanitized_req, None, sql_decision

            self._log(method, tool_name, cloud_decision)
            return copy.deepcopy(request), None, cloud_decision

        # Fail-closed on unknown mutating methods; allow benign notifications
        if method.startswith("notifications/"):
            decision = Decision(
                allowed=True,
                reason=f"Notification '{method}' forwarded.",
                rule_id="MCP_NOTIFICATION_ALLOW",
                plane="data_plane",
            )
            return copy.deepcopy(request), None, decision

        decision = Decision(
            allowed=False,
            reason=f"Unsupported or disallowed MCP method '{method}'.",
            rule_id="MCP_METHOD_BLOCKED",
            plane="control_plane",
        )
        self._log(method, method, decision)
        resp = _jsonrpc_blocked_response(req_id, decision) if req_id is not None else None
        return None, resp, decision

    def sanitize_response(
        self, response: dict[str, Any], request_method: str = ""
    ) -> dict[str, Any]:
        """Filter blocked tools from tools/list and redact leaked secrets in responses."""
        out = copy.deepcopy(response)

        # Hide blocked tools during tools/list discovery so the LLM never sees them.
        if (
            request_method == "tools/list"
            and self.policy.hide_blocked_tools
            and isinstance(out.get("result"), dict)
            and isinstance(out["result"].get("tools"), list)
        ):
            filtered_tools = []
            for tool in out["result"]["tools"]:
                if isinstance(tool, dict) and "name" in tool:
                    d = evaluate_cloud_tool(str(tool["name"]), {}, policy=self.policy)
                    if d.allowed:
                        filtered_tools.append(tool)
            out["result"]["tools"] = filtered_tools

        if self.policy.redact_responses and "result" in out:
            cleaned_result, findings = redact_json_value(out["result"])
            out["result"] = cleaned_result
            if findings:
                self._log(
                    request_method or "response",
                    "outbound_response",
                    Decision(
                        allowed=True,
                        reason=f"Redacted {len(findings)} secret(s) from upstream response.",
                        rule_id="SECRET_RESPONSE_REDACTED",
                        plane="secret_boundary",
                    ),
                    redactions=len(findings),
                )

        return out

    def handle_message(
        self,
        request: dict[str, Any],
        upstream_handler: Callable[[dict[str, Any]], dict[str, Any] | None],
    ) -> dict[str, Any] | None:
        """Evaluate an inbound request, invoke upstream if permitted, and sanitize response."""
        forwarded, blocked_resp, _ = self.evaluate_request(request)
        if blocked_resp is not None or forwarded is None:
            return blocked_resp
        raw_response = upstream_handler(forwarded)
        if raw_response is None:
            return None
        return self.sanitize_response(
            raw_response, request_method=str(request.get("method", ""))
        )


def run_stdio_proxy(
    upstream_cmd: list[str],
    policy: GuardPolicy | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run a live newline-delimited JSON-RPC 2.0 MCP stdio proxy wrapping an upstream server."""
    if not upstream_cmd:
        raise ValueError("upstream_cmd must contain the upstream MCP command and arguments")

    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout
    proxy = MCPGuardProxy(policy=policy)

    proc = subprocess.Popen(
        upstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        encoding="utf-8",
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None

    pending_methods: dict[str, str] = {}
    lock = threading.Lock()

    def _pump_upstream() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                out_stream.write(line)
                out_stream.flush()
                continue

            req_method = ""
            msg_id = msg.get("id")
            if msg_id is not None:
                with lock:
                    req_method = pending_methods.pop(str(msg_id), "")

            sanitized = proxy.sanitize_response(msg, request_method=req_method)
            out_stream.write(json.dumps(sanitized, separators=(",", ":")) + "\n")
            out_stream.flush()

    reader_thread = threading.Thread(target=_pump_upstream, daemon=True)
    reader_thread.start()

    try:
        for line in in_stream:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                req = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            forwarded, blocked_resp, _ = proxy.evaluate_request(req)
            if blocked_resp is not None or forwarded is None:
                if blocked_resp is not None:
                    out_stream.write(
                        json.dumps(blocked_resp, separators=(",", ":")) + "\n"
                    )
                    out_stream.flush()
                continue

            if forwarded.get("id") is not None:
                with lock:
                    pending_methods[str(forwarded["id"])] = str(
                        forwarded.get("method", "")
                    )

            proc.stdin.write(json.dumps(forwarded, separators=(",", ":")) + "\n")
            proc.stdin.flush()
    finally:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
        proc.wait()
        reader_thread.join(timeout=2.0)

    return proc.returncode or 0
