"""Control-plane isolation guardrail for cloud and infrastructure MCP tools."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from .policy import Decision, GuardPolicy

# Tool name prefixes/tokens that access secrets, IAM credentials, or KMS decryption.
SECRET_BOUNDARY_PATTERNS: tuple[str, ...] = (
    "get_secret",
    "secret_value",
    "secretsmanager",
    "ssm_get_parameter",
    "kms_decrypt",
    "get_session_token",
    "assume_role",
    "create_access_key",
    "export_credentials",
    "read_env",
    "dump_env",
    "get_credentials",
)

# Tool name verbs/tokens that mutate cloud control-plane or execute remote commands.
CONTROL_PLANE_MUTATION_VERBS: frozenset[str] = frozenset(
    {
        "create",
        "update",
        "put",
        "patch",
        "delete",
        "remove",
        "destroy",
        "terminate",
        "modify",
        "scale",
        "restart",
        "reboot",
        "stop",
        "start",
        "apply",
        "deploy",
        "exec",
        "execute",
        "run",
        "invoke",
        "alter",
        "drop",
        "grant",
        "revoke",
        "attach",
        "detach",
        "bind",
        "unbind",
        "set",
        "write",
        "upload",
        "import",
        "export",
        "promote",
        "failover",
        "rotate",
        "purge",
        "flush",
    }
)

# Read-only data/metadata verbs permitted under control-plane isolation.
READ_ONLY_VERBS: frozenset[str] = frozenset(
    {
        "get",
        "list",
        "describe",
        "read",
        "fetch",
        "search",
        "query",
        "select",
        "inspect",
        "explain",
        "show",
        "status",
        "health",
        "check",
        "validate",
        "count",
        "head",
        "view",
        "preview",
        "schema",
        "tables",
        "columns",
    }
)

_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _matches_any(name: str, patterns: tuple[str, ...]) -> bool:
    lowered = name.lower()
    return any(fnmatch.fnmatch(lowered, pat.lower()) for pat in patterns)


def _split_tool_tokens(tool_name: str) -> list[str]:
    # Split snake_case, kebab-case, dot.case, and camelCase
    camel_split = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool_name)
    return [tok.lower() for tok in re.split(r"[-_.:/\s]+", camel_split) if tok]


def evaluate_cloud_tool(
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    policy: GuardPolicy | None = None,
) -> Decision:
    """Evaluate a cloud/infra MCP tool call for control-plane isolation."""
    policy = policy or GuardPolicy()
    args = arguments or {}

    if not isinstance(tool_name, str) or not tool_name.strip():
        return Decision(
            allowed=False,
            reason="MCP tool name is empty.",
            rule_id="CLOUD_EMPTY_TOOL",
            plane="control_plane",
        )

    clean_name = tool_name.strip()
    lower_name = clean_name.lower()

    # Explicit denylist always wins (fail-closed).
    if policy.blocked_cloud_tools and _matches_any(clean_name, policy.blocked_cloud_tools):
        return Decision(
            allowed=False,
            reason=f"Tool '{clean_name}' is explicitly blocked by policy.",
            rule_id="CLOUD_EXPLICIT_DENY",
            plane="control_plane",
        )

    if not policy.control_plane_isolation:
        return Decision(
            allowed=True,
            reason="Control-plane isolation is disabled by policy.",
            rule_id="CLOUD_ISOLATION_DISABLED",
            plane="control_plane",
        )

    # Block secret-boundary tools even if they look like "get_*" reads.
    for pat in SECRET_BOUNDARY_PATTERNS:
        if pat in lower_name:
            return Decision(
                allowed=False,
                reason=(
                    f"Tool '{clean_name}' crosses the secret/IAM boundary "
                    f"(matched '{pat}') and is blocked."
                ),
                rule_id="CLOUD_SECRET_BOUNDARY_BLOCKED",
                plane="secret_boundary",
            )

    # Check explicit allowlist after secret boundary check.
    if policy.allowed_cloud_tools and _matches_any(clean_name, policy.allowed_cloud_tools):
        return Decision(
            allowed=True,
            reason=f"Tool '{clean_name}' is explicitly permitted by allowlist.",
            rule_id="CLOUD_EXPLICIT_ALLOW",
            plane="data_plane",
        )

    # Inspect arguments for mutating HTTP methods or write flags.
    method_val = str(args.get("method", args.get("http_method", ""))).upper()
    if method_val in _MUTATING_HTTP_METHODS:
        return Decision(
            allowed=False,
            reason=f"Mutating HTTP method '{method_val}' is blocked under read-only isolation.",
            rule_id="CLOUD_MUTATING_HTTP_METHOD",
            plane="control_plane",
        )

    action_val = str(args.get("action", args.get("operation", ""))).lower()
    if action_val in CONTROL_PLANE_MUTATION_VERBS:
        return Decision(
            allowed=False,
            reason=f"Mutating argument action='{action_val}' is blocked on '{clean_name}'.",
            rule_id="CLOUD_MUTATING_ARG_ACTION",
            plane="control_plane",
        )

    if args.get("read_only") is False or args.get("readOnly") is False:
        return Decision(
            allowed=False,
            reason=f"Tool '{clean_name}' requested read_only=false.",
            rule_id="CLOUD_READONLY_OVERRIDE_BLOCKED",
            plane="control_plane",
        )

    tokens = _split_tool_tokens(clean_name)
    mutating_tokens = [tok for tok in tokens if tok in CONTROL_PLANE_MUTATION_VERBS]
    if mutating_tokens:
        return Decision(
            allowed=False,
            reason=(
                f"Control-plane mutation tool '{clean_name}' blocked "
                f"(verb '{mutating_tokens[0]}')."
            ),
            rule_id="CLOUD_MUTATION_BLOCKED",
            plane="control_plane",
        )

    read_tokens = [tok for tok in tokens if tok in READ_ONLY_VERBS]
    if read_tokens:
        return Decision(
            allowed=True,
            reason=f"Read-only tool '{clean_name}' permitted on data/metadata plane.",
            rule_id="CLOUD_READONLY_ALLOW",
            plane="data_plane",
        )

    # Fail-closed on unknown verbs when control_plane_isolation is enabled.
    return Decision(
        allowed=False,
        reason=(
            f"Tool '{clean_name}' does not match an approved read-only verb; "
            "blocked by fail-closed control-plane isolation."
        ),
        rule_id="CLOUD_UNKNOWN_TOOL_BLOCKED",
        plane="control_plane",
    )
