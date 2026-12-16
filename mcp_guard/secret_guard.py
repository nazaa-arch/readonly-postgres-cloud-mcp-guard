"""Local secret file blocking and credential/token redaction."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import unquote, urlparse

from .policy import Decision, GuardPolicy

# Exact filenames (lowercased) that commonly hold local secrets or credentials.
SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".pgpass",
        ".my.cnf",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".dockercfg",
        ".htpasswd",
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
        "id_dsa",
        "id_ecdsa",
        "authorized_keys",
        "known_hosts",
        "kubeconfig",
        "credentials",
        "credentials.json",
        "service-account.json",
        "service_account.json",
        "application_default_credentials.json",
        "terraform.tfstate",
        "terraform.tfstate.backup",
        "terraform.tfvars",
        "secrets.yaml",
        "secrets.yml",
        "secrets.json",
        "master.key",
        "sam",
    }
)

# Safe template filenames that are commonly inspected in dev workflows.
ALLOWED_ENV_TEMPLATES: frozenset[str] = frozenset(
    {
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.schema",
    }
)

SENSITIVE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".keystore",
        ".tfvars",
        ".kdbx",
    }
)

SENSITIVE_PATH_FRAGMENTS: tuple[str, ...] = (
    "/.ssh/",
    "/.aws/",
    "/.azure/",
    "/.kube/",
    "/.config/gcloud/",
    "/.gnupg/",
    "/.docker/config.json",
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/proc/self/environ",
    "/appdata/roaming/",
    "/appdata/local/",
    "/windows/system32/config/",
)


@dataclass(frozen=True)
class SecretFinding:
    """A secret pattern detected and redacted from text."""

    kind: str
    match_preview: str


_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "postgres_uri_password",
        re.compile(
            r"\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s/@]+:)([^@\s/]+)(@)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
    (
        "aws_access_key_id",
        re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b"),
        "[REDACTED_AWS_KEY_ID]",
    ),
    (
        "aws_secret_access_key",
        re.compile(
            r"(?i)(aws_secret_access_key\s*[:=]\s*['\"]?)([A-Za-z0-9/+=]{30,})(['\"]?)"
        ),
        r"\1[REDACTED_AWS_SECRET]\3",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    (
        "gcp_api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "[REDACTED_GCP_API_KEY]",
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "[REDACTED_SLACK_TOKEN]",
    ),
    (
        "api_bearer_or_sk",
        re.compile(r"\b(?:sk-ant-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{20,})\b"),
        "[REDACTED_API_KEY]",
    ),
    (
        "bearer_header",
        re.compile(r"(?i)(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9\-._~+/]+=*)"),
        r"\1[REDACTED_BEARER_TOKEN]",
    ),
    (
        "generic_secret_kv",
        re.compile(
            r"(?i)(\b(?:password|passwd|db_password|pgpassword|secret_key|api_secret|client_secret|access_token|refresh_token)\b\s*[:=]\s*['\"]?)([^\s'\",;}{]{6,})(['\"]?)"
        ),
        r"\1[REDACTED]\3",
    ),
)


def _normalize_candidate_path(path_or_uri: str) -> str:
    raw = unquote(path_or_uri.strip())
    if raw.lower().startswith("file://"):
        parsed = urlparse(raw)
        raw = parsed.path or raw[7:]
        # Handle file:///C:/... on Windows
        if len(raw) >= 3 and raw[0] == "/" and raw[2] == ":":
            raw = raw[1:]
    normalized = raw.replace("\\", "/")
    return normalized


def check_path_access(path_or_uri: str, policy: GuardPolicy | None = None) -> Decision:
    """Check whether a local file path or URI is safe from secret leakage."""
    policy = policy or GuardPolicy()
    if not policy.block_local_secrets:
        return Decision(
            allowed=True,
            reason="Local secret blocking is disabled by policy.",
            rule_id="SECRET_PATH_DISABLED",
            plane="secret_boundary",
        )

    if not isinstance(path_or_uri, str) or not path_or_uri.strip():
        return Decision(
            allowed=False,
            reason="Path or URI is empty.",
            rule_id="SECRET_PATH_EMPTY",
            plane="secret_boundary",
        )

    norm = _normalize_candidate_path(path_or_uri)
    lower = norm.lower()

    # Check raw traversal attempts first.
    parts = [p for p in lower.split("/") if p]
    if ".." in parts:
        return Decision(
            allowed=False,
            reason=f"Path traversal ('..') rejected in '{path_or_uri}'.",
            rule_id="SECRET_PATH_TRAVERSAL",
            plane="secret_boundary",
        )

    # Home-relative sensitive paths
    if lower.startswith("~/") and any(
        lower.startswith(prefix)
        for prefix in ("~/.ssh", "~/.aws", "~/.kube", "~/.config/gcloud", "~/.gnupg", "~/.pgpass", "~/.netrc", "~/.env")
    ):
        return Decision(
            allowed=False,
            reason=f"Access to user home credential path '{path_or_uri}' is blocked.",
            rule_id="SECRET_HOME_CONFIG",
            plane="secret_boundary",
        )

    # Sensitive directory fragments
    padded = f"/{lower.lstrip('/')}"
    for fragment in SENSITIVE_PATH_FRAGMENTS:
        if fragment in padded or padded.endswith(fragment.rstrip("/")):
            return Decision(
                allowed=False,
                reason=f"Access to protected credential directory/file matching '{fragment}' is blocked.",
                rule_id="SECRET_PROTECTED_DIR",
                plane="secret_boundary",
            )

    posix_path = PurePosixPath(lower)
    filename = posix_path.name

    # Block .env and .env.* except explicit templates.
    if (filename == ".env" or filename.startswith(".env.")) and filename not in ALLOWED_ENV_TEMPLATES:
        return Decision(
            allowed=False,
            reason=f"Access to environment secret file '{filename}' is blocked.",
            rule_id="SECRET_ENV_FILE",
            plane="secret_boundary",
        )

    if filename in SENSITIVE_FILENAMES or filename.startswith("service-account"):
        return Decision(
            allowed=False,
            reason=f"Access to sensitive credential file '{filename}' is blocked.",
            rule_id="SECRET_SENSITIVE_FILENAME",
            plane="secret_boundary",
        )

    if posix_path.suffix in SENSITIVE_EXTENSIONS:
        return Decision(
            allowed=False,
            reason=f"Access to sensitive key/certificate extension '{posix_path.suffix}' is blocked.",
            rule_id="SECRET_SENSITIVE_EXTENSION",
            plane="secret_boundary",
        )

    # Enforce workspace root containment if configured.
    if policy.allowed_workspace_roots:
        resolved = os.path.abspath(norm)
        allowed_roots = [os.path.abspath(r) for r in policy.allowed_workspace_roots]
        if not any(
            resolved == root or resolved.startswith(root.rstrip("/\\") + os.sep)
            for root in allowed_roots
        ):
            return Decision(
                allowed=False,
                reason=f"Path '{path_or_uri}' is outside allowed workspace roots.",
                rule_id="SECRET_OUTSIDE_WORKSPACE",
                plane="secret_boundary",
            )

    return Decision(
        allowed=True,
        reason="Path passed local secret and traversal checks.",
        rule_id="SECRET_PATH_ALLOW",
        plane="secret_boundary",
        sanitized_value=norm,
    )


def scan_and_redact(text: str) -> tuple[str, list[SecretFinding]]:
    """Scan text for embedded credentials/keys and replace them with redaction markers."""
    if not text:
        return text, []

    redacted = text
    findings: list[SecretFinding] = []

    for kind, pattern, replacement in _SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        for match in matches:
            snippet = match.group(0)
            preview = snippet[:12] + "..." if len(snippet) > 12 else "***"
            findings.append(SecretFinding(kind=kind, match_preview=preview))
        redacted = pattern.sub(replacement, redacted)

    return redacted, findings


def redact_json_value(value: Any) -> tuple[Any, list[SecretFinding]]:
    """Recursively redact secrets inside JSON-compatible Python structures."""
    all_findings: list[SecretFinding] = []

    if isinstance(value, str):
        cleaned, found = scan_and_redact(value)
        return cleaned, found

    if isinstance(value, list):
        out_list = []
        for item in value:
            cleaned_item, found = redact_json_value(item)
            out_list.append(cleaned_item)
            all_findings.extend(found)
        return out_list, all_findings

    if isinstance(value, dict):
        out_dict = {}
        for k, v in value.items():
            cleaned_val, found = redact_json_value(v)
            out_dict[k] = cleaned_val
            all_findings.extend(found)
        return out_dict, all_findings

    return value, []


_PATH_LIKE_ARG_KEYS: frozenset[str] = frozenset(
    {
        "path",
        "file",
        "filepath",
        "file_path",
        "uri",
        "url",
        "config",
        "config_path",
        "env_file",
        "key_file",
        "credentials_file",
        "kubeconfig",
        "target",
    }
)


def scan_arguments_for_leaks(
    arguments: Any, policy: GuardPolicy | None = None
) -> Decision:
    """Recursively inspect MCP tool arguments for blocked local paths or embedded secrets."""
    policy = policy or GuardPolicy()
    if not policy.block_local_secrets:
        return Decision(
            allowed=True,
            reason="Argument secret scanning disabled by policy.",
            rule_id="SECRET_ARGS_DISABLED",
            plane="secret_boundary",
        )

    def _walk(node: Any, key_hint: str = "") -> Decision | None:
        if isinstance(node, dict):
            for k, v in node.items():
                res = _walk(v, str(k).lower())
                if res is not None:
                    return res
            return None

        if isinstance(node, list):
            for item in node:
                res = _walk(item, key_hint)
                if res is not None:
                    return res
            return None

        if isinstance(node, str):
            stripped = node.strip()
            looks_like_path = (
                key_hint in _PATH_LIKE_ARG_KEYS
                or stripped.startswith(("file://", "~/", "/etc/", "/proc/", "/root/", "/home/", "C:\\", "c:\\"))
                or any(
                    tok in stripped.lower()
                    for tok in (".env", ".pgpass", ".ssh/", ".aws/", ".kube/", "credentials.json", ".pem", ".key")
                )
            )
            if looks_like_path:
                path_decision = check_path_access(stripped, policy=policy)
                if not path_decision.allowed:
                    return path_decision

            _, findings = scan_and_redact(stripped)
            if findings:
                kinds = ", ".join(sorted({f.kind for f in findings}))
                return Decision(
                    allowed=False,
                    reason=f"Blocked outbound/inbound credential material in arguments ({kinds}).",
                    rule_id="SECRET_CREDENTIAL_IN_ARGS",
                    plane="secret_boundary",
                )
        return None

    blocked = _walk(arguments)
    if blocked is not None:
        return blocked

    return Decision(
        allowed=True,
        reason="Tool arguments passed local secret and path leak checks.",
        rule_id="SECRET_ARGS_ALLOW",
        plane="secret_boundary",
    )
