"""Read-Only Postgres & Cloud MCP Guardrail Wrapper.

Provides control-plane isolation, strict read-only PostgreSQL SQL enforcement,
local secret/config leak prevention, and a JSON-RPC 2.0 MCP stdio proxy.
"""

from .cloud_guard import evaluate_cloud_tool
from .policy import Decision, GuardPolicy
from .proxy import AuditEvent, AuditLogger, MCPGuardProxy
from .secret_guard import (
    SecretFinding,
    check_path_access,
    redact_json_value,
    scan_arguments_for_leaks,
    scan_and_redact,
)
from .sql_guard import validate_postgres_dsn, validate_sql, wrap_readonly_transaction

__all__ = [
    "AuditEvent",
    "AuditLogger",
    "Decision",
    "GuardPolicy",
    "MCPGuardProxy",
    "SecretFinding",
    "check_path_access",
    "evaluate_cloud_tool",
    "redact_json_value",
    "scan_and_redact",
    "scan_arguments_for_leaks",
    "validate_postgres_dsn",
    "validate_sql",
    "wrap_readonly_transaction",
]

__version__ = "0.1.0"
