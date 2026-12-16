"""Policy configuration and guardrail decision models."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Decision:
    """Result of evaluating an action, query, path, or MCP call against a policy."""

    allowed: bool
    reason: str
    rule_id: str
    plane: str
    sanitized_value: str | None = None
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Serialize decision to a JSON-compatible dictionary."""
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "rule_id": self.rule_id,
            "plane": self.plane,
            "sanitized_value": self.sanitized_value,
            "warnings": list(self.warnings),
        }


@dataclass
class GuardPolicy:
    """Fail-closed policy configuration for control-plane isolation."""

    read_only: bool = True
    control_plane_isolation: bool = True
    block_local_secrets: bool = True
    redact_responses: bool = True
    hide_blocked_tools: bool = True
    allow_explain_analyze: bool = False
    max_sql_statements: int = 1
    default_row_limit: int = 500
    enforce_row_limit: bool = True
    allowed_sql_roots: tuple[str, ...] = (
        "SELECT",
        "WITH",
        "SHOW",
        "EXPLAIN",
        "VALUES",
    )
    allowed_cloud_tools: tuple[str, ...] = ()
    blocked_cloud_tools: tuple[str, ...] = ()
    allowed_workspace_roots: tuple[str, ...] = ()
    audit_log_path: str | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GuardPolicy":
        """Construct a GuardPolicy from a dictionary, coercing list fields to tuples."""
        tuple_fields = {
            "allowed_sql_roots",
            "allowed_cloud_tools",
            "blocked_cloud_tools",
            "allowed_workspace_roots",
        }
        kwargs: dict[str, Any] = {}
        for key, value in data.items():
            if not hasattr(cls, key):
                continue
            if key in tuple_fields and isinstance(value, (list, tuple)):
                kwargs[key] = tuple(str(item) for item in value)
            else:
                kwargs[key] = value
        return cls(**kwargs)

    @classmethod
    def from_json_file(cls, path: str | Path) -> "GuardPolicy":
        """Load a GuardPolicy from a JSON file."""
        raw = Path(path).read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Policy JSON root must be an object")
        return cls.from_dict(data)

    def to_dict(self) -> dict[str, Any]:
        """Serialize policy to a JSON-compatible dictionary."""
        data = asdict(self)
        for key in (
            "allowed_sql_roots",
            "allowed_cloud_tools",
            "blocked_cloud_tools",
            "allowed_workspace_roots",
        ):
            data[key] = list(data[key])
        return data
