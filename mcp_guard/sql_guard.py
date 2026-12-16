"""Strict read-only PostgreSQL SQL guardrail and DSN validator."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

from .policy import Decision, GuardPolicy

# Keywords that mutate state, schema, privileges, locks, or transaction lifecycle.
FORBIDDEN_SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "TRUNCATE",
        "GRANT",
        "REVOKE",
        "MERGE",
        "UPSERT",
        "CALL",
        "DO",
        "COPY",
        "LOCK",
        "VACUUM",
        "REINDEX",
        "CLUSTER",
        "SET",
        "RESET",
        "DISCARD",
        "LISTEN",
        "NOTIFY",
        "UNLISTEN",
        "PREPARE",
        "EXECUTE",
        "DEALLOCATE",
        "BEGIN",
        "START",
        "COMMIT",
        "ROLLBACK",
        "END",
        "SAVEPOINT",
        "RELEASE",
        "COMMENT",
        "REFRESH",
        "IMPORT",
        "REASSIGN",
        "SECURITY",
        "CHECKPOINT",
    }
)

# PostgreSQL system/filesystem/network/session-mutation functions blocked in read-only mode.
DANGEROUS_PG_FUNCTIONS: frozenset[str] = frozenset(
    {
        "pg_read_file",
        "pg_read_binary_file",
        "pg_ls_dir",
        "pg_ls_logdir",
        "pg_ls_waldir",
        "pg_ls_tmpdir",
        "pg_stat_file",
        "pg_file_write",
        "pg_file_unlink",
        "pg_file_rename",
        "lo_import",
        "lo_export",
        "lo_get",
        "lo_put",
        "lo_create",
        "lo_unlink",
        "lo_from_bytea",
        "dblink",
        "dblink_exec",
        "dblink_connect",
        "dblink_connect_u",
        "dblink_send_query",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "set_config",
        "pg_export_snapshot",
        "query_to_xml",
        "query_to_xmlschema",
        "query_to_xml_and_xmlschema",
        "brin_summarize_new_values",
        "brin_desummarize_range",
        "gin_clean_pending_list",
    }
)

_DOLLAR_TAG_RE = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*\$|\$\$")


@dataclass(frozen=True)
class _Token:
    kind: str  # "word", "punct", "op"
    value: str
    depth: int


def _tokenize_sql(sql: str) -> tuple[list[list[_Token]], str | None]:
    """Tokenize SQL into statements while stripping comments and string literals.

    Returns (statements_tokens, error_reason).
    """
    statements: list[list[_Token]] = [[]]
    depth = 0
    i = 0
    n = len(sql)

    while i < n:
        ch = sql[i]

        # Whitespace
        if ch.isspace():
            i += 1
            continue

        # Single-line comment -- ...
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            newline_idx = sql.find("\n", i + 2)
            i = n if newline_idx == -1 else newline_idx + 1
            continue

        # Block comment /* ... */ (supports nesting as PostgreSQL does)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            comment_depth = 1
            i += 2
            while i < n and comment_depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    comment_depth += 1
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    comment_depth -= 1
                    i += 2
                else:
                    i += 1
            if comment_depth > 0:
                return [], "Unclosed SQL block comment"
            continue

        # Single-quoted string literal '...' or E'...'
        if ch == "'" or (ch in ("E", "e") and i + 1 < n and sql[i + 1] == "'"):
            is_escape = ch in ("E", "e")
            i += 2 if is_escape else 1
            closed = False
            while i < n:
                if is_escape and sql[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if sql[i] == "'":
                    if i + 1 < n and sql[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                i += 1
            if not closed:
                return [], "Unclosed SQL string literal"
            statements[-1].append(_Token("literal", "'...'", depth))
            continue

        # Double-quoted identifier "..."
        if ch == '"':
            start = i
            i += 1
            closed = False
            buf: list[str] = []
            while i < n:
                if sql[i] == '"':
                    if i + 1 < n and sql[i + 1] == '"':
                        buf.append('"')
                        i += 2
                        continue
                    i += 1
                    closed = True
                    break
                buf.append(sql[i])
                i += 1
            if not closed:
                return [], "Unclosed quoted SQL identifier"
            statements[-1].append(_Token("ident", "".join(buf), depth))
            _ = start
            continue

        # PostgreSQL dollar-quoted string $tag$...$tag$
        if ch == "$":
            match = _DOLLAR_TAG_RE.match(sql, i)
            if match:
                tag = match.group(0)
                end_idx = sql.find(tag, match.end())
                if end_idx == -1:
                    return [], f"Unclosed dollar-quoted literal {tag}"
                i = end_idx + len(tag)
                statements[-1].append(_Token("literal", "$...$", depth))
                continue

        # Statement separator
        if ch == ";":
            statements.append([])
            i += 1
            continue

        # Parentheses
        if ch == "(":
            statements[-1].append(_Token("punct", "(", depth))
            depth += 1
            i += 1
            continue

        if ch == ")":
            depth = max(0, depth - 1)
            statements[-1].append(_Token("punct", ")", depth))
            i += 1
            continue

        # Word / keyword / identifier
        if ch.isalpha() or ch == "_":
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] in ("_", "$")):
                i += 1
            statements[-1].append(_Token("word", sql[start:i], depth))
            continue

        # Number
        if ch.isdigit():
            start = i
            i += 1
            while i < n and (sql[i].isalnum() or sql[i] == "."):
                i += 1
            statements[-1].append(_Token("literal", sql[start:i], depth))
            continue

        # Punctuation / operators
        statements[-1].append(_Token("op", ch, depth))
        i += 1

    non_empty = [stmt for stmt in statements if stmt]
    return non_empty, None


def _strip_trailing_semicolon(sql: str) -> tuple[str, bool]:
    stripped = sql.rstrip()
    if stripped.endswith(";"):
        return stripped[:-1].rstrip(), True
    return stripped, False


def validate_sql(sql: str, policy: GuardPolicy | None = None) -> Decision:
    """Validate a PostgreSQL SQL query against strict read-only guardrails."""
    policy = policy or GuardPolicy()
    if not isinstance(sql, str) or not sql.strip():
        return Decision(
            allowed=False,
            reason="SQL query is empty or whitespace-only.",
            rule_id="SQL_EMPTY",
            plane="data_plane",
        )

    statements, parse_error = _tokenize_sql(sql)
    if parse_error is not None:
        return Decision(
            allowed=False,
            reason=f"Rejected malformed SQL: {parse_error}.",
            rule_id="SQL_SYNTAX_UNCLOSED",
            plane="data_plane",
        )

    if not statements:
        return Decision(
            allowed=False,
            reason="SQL contains no executable tokens.",
            rule_id="SQL_EMPTY",
            plane="data_plane",
        )

    if len(statements) > policy.max_sql_statements:
        return Decision(
            allowed=False,
            reason=(
                f"Multi-statement SQL rejected ({len(statements)} statements; "
                f"max allowed is {policy.max_sql_statements})."
            ),
            rule_id="SQL_MULTI_STATEMENT",
            plane="data_plane",
        )

    tokens = statements[0]
    first_word = next((t.value.upper() for t in tokens if t.kind == "word"), "")
    allowed_roots = {root.upper() for root in policy.allowed_sql_roots}

    if not policy.read_only:
        return Decision(
            allowed=True,
            reason="Read-only SQL enforcement is disabled by policy.",
            rule_id="SQL_READONLY_DISABLED",
            plane="data_plane",
            sanitized_value=sql.strip(),
        )

    if first_word not in allowed_roots:
        return Decision(
            allowed=False,
            reason=(
                f"SQL root command '{first_word or 'UNKNOWN'}' is not in read-only "
                f"allowlist ({', '.join(sorted(allowed_roots))})."
            ),
            rule_id="SQL_ROOT_NOT_ALLOWED",
            plane="data_plane",
        )

    upper_words = [t.value.upper() for t in tokens if t.kind == "word"]

    # Block EXPLAIN ANALYZE because it executes the underlying query plan.
    if first_word == "EXPLAIN" and not policy.allow_explain_analyze:
        if "ANALYZE" in upper_words or "ANALYSE" in upper_words:
            return Decision(
                allowed=False,
                reason="EXPLAIN ANALYZE is blocked because it executes the statement.",
                rule_id="SQL_EXPLAIN_ANALYZE_BLOCKED",
                plane="data_plane",
            )

    # Check every word token (including inside CTEs and subqueries) for forbidden commands.
    for idx, tok in enumerate(tokens):
        if tok.kind != "word":
            continue
        upper = tok.value.upper()
        lower = tok.value.lower()

        if upper in FORBIDDEN_SQL_KEYWORDS:
            return Decision(
                allowed=False,
                reason=f"Forbidden write/admin SQL keyword '{upper}' detected.",
                rule_id="SQL_FORBIDDEN_KEYWORD",
                plane="data_plane",
            )

        # Block SELECT ... INTO <table_name> table creation.
        if upper == "INTO" and first_word in ("SELECT", "WITH"):
            return Decision(
                allowed=False,
                reason="SELECT ... INTO is blocked because it creates tables.",
                rule_id="SQL_SELECT_INTO_BLOCKED",
                plane="data_plane",
            )

        # Block row-level locking clauses (FOR UPDATE / FOR NO KEY UPDATE).
        if upper == "FOR" and idx + 1 < len(tokens):
            next_upper = tokens[idx + 1].value.upper()
            if next_upper == "UPDATE" or (
                next_upper == "NO"
                and idx + 3 < len(tokens)
                and tokens[idx + 2].value.upper() == "KEY"
                and tokens[idx + 3].value.upper() == "UPDATE"
            ):
                return Decision(
                    allowed=False,
                    reason="Row-level locking clause (FOR UPDATE) is blocked in read-only mode.",
                    rule_id="SQL_LOCKING_CLAUSE_BLOCKED",
                    plane="data_plane",
                )

        # Block dangerous PostgreSQL filesystem, network, and admin functions.
        if lower in DANGEROUS_PG_FUNCTIONS:
            return Decision(
                allowed=False,
                reason=f"Dangerous PostgreSQL function '{lower}()' is blocked.",
                rule_id="SQL_DANGEROUS_FUNCTION",
                plane="data_plane",
            )

    # Enforce row limit on top-level SELECT / WITH queries if missing.
    warnings: list[str] = []
    sanitized_sql = sql.strip()
    if policy.enforce_row_limit and first_word in ("SELECT", "WITH"):
        top_level_words = {
            t.value.upper() for t in tokens if t.kind == "word" and t.depth == 0
        }
        if "LIMIT" not in top_level_words and "FETCH" not in top_level_words:
            base_sql, had_semi = _strip_trailing_semicolon(sanitized_sql)
            sanitized_sql = f"{base_sql} LIMIT {policy.default_row_limit}" + (
                ";" if had_semi else ""
            )
            warnings.append(
                f"Injected default LIMIT {policy.default_row_limit} to bound result size."
            )

    return Decision(
        allowed=True,
        reason="SQL query passed strict read-only inspection.",
        rule_id="SQL_READONLY_ALLOW",
        plane="data_plane",
        sanitized_value=sanitized_sql,
        warnings=tuple(warnings),
    )


def wrap_readonly_transaction(sql: str, policy: GuardPolicy | None = None) -> str:
    """Validate SQL and wrap it in a PostgreSQL READ ONLY transaction block."""
    decision = validate_sql(sql, policy=policy)
    if not decision.allowed:
        raise ValueError(f"[{decision.rule_id}] {decision.reason}")
    query = (decision.sanitized_value or sql).strip().rstrip(";")
    return f"BEGIN TRANSACTION READ ONLY;\n{query};\nCOMMIT;"


def validate_postgres_dsn(dsn: str) -> Decision:
    """Validate a PostgreSQL DSN, rejecting embedded credentials or unsafe options."""
    if not isinstance(dsn, str) or not dsn.strip():
        return Decision(
            allowed=False,
            reason="PostgreSQL DSN is empty.",
            rule_id="DSN_EMPTY",
            plane="secret_boundary",
        )

    raw = dsn.strip()
    if any(ch in raw for ch in ("\n", "\r", "\0")):
        return Decision(
            allowed=False,
            reason="PostgreSQL DSN contains illegal control characters.",
            rule_id="DSN_CONTROL_CHARS",
            plane="secret_boundary",
        )

    if raw.startswith(("postgres://", "postgresql://")):
        parsed = urlparse(raw)
        if not parsed.hostname:
            return Decision(
                allowed=False,
                reason="PostgreSQL DSN is missing a hostname.",
                rule_id="DSN_MISSING_HOST",
                plane="secret_boundary",
            )
        if parsed.password:
            user_part = f"{parsed.username}:[REDACTED]@" if parsed.username else ""
            port_part = f":{parsed.port}" if parsed.port else ""
            redacted = (
                f"{parsed.scheme}://{user_part}{parsed.hostname}{port_part}"
                f"{parsed.path}"
            )
            return Decision(
                allowed=False,
                reason=(
                    "PostgreSQL DSN contains an inline password; use IAM/secret-manager "
                    "references or environment injection outside the MCP context."
                ),
                rule_id="DSN_INLINE_PASSWORD",
                plane="secret_boundary",
                sanitized_value=redacted,
            )
        warnings: list[str] = []
        if "sslmode=disable" in raw.lower():
            warnings.append("DSN uses sslmode=disable; TLS is recommended.")
        return Decision(
            allowed=True,
            reason="PostgreSQL URI DSN validated without embedded secrets.",
            rule_id="DSN_VALID",
            plane="data_plane",
            sanitized_value=raw,
            warnings=tuple(warnings),
        )

    # Key-value libpq style DSN check
    if re.search(r"\bpassword\s*=", raw, re.IGNORECASE):
        redacted = re.sub(
            r"(\bpassword\s*=\s*)(\S+)",
            r"\1[REDACTED]",
            raw,
            flags=re.IGNORECASE,
        )
        return Decision(
            allowed=False,
            reason="libpq DSN contains an inline password parameter.",
            rule_id="DSN_INLINE_PASSWORD",
            plane="secret_boundary",
            sanitized_value=redacted,
        )

    return Decision(
        allowed=True,
        reason="PostgreSQL DSN validated without embedded secrets.",
        rule_id="DSN_VALID",
        plane="data_plane",
        sanitized_value=raw,
    )
