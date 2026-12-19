# Read-Only Postgres & Cloud MCP Guardrail Wrapper (`readonly-postgres-cloud-mcp-guard`)

[![CI](https://github.com/nazaa-arch/readonly-postgres-cloud-mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/readonly-postgres-cloud-mcp-guard/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A lightweight, fail-closed **control-plane isolation** MCP guardrail wrapper for AI agents. It enforces strict read-only PostgreSQL access, isolates cloud/infrastructure MCP tools to read-only data/metadata planes, blocks local secret/configuration file leaks, and redacts credentials from outbound responses.

---

## Why Control-Plane Isolation?

When AI coding or operations agents connect to PostgreSQL, cloud APIs, or local workspaces over the Model Context Protocol (MCP), overly permissive tools create three high-impact risks:

1. **Unintended Data or Schema Mutation** — `DELETE`, `DROP`, writable CTEs (`WITH x AS (DELETE ...)`), `EXPLAIN ANALYZE`, `COPY ... PROGRAM`, or stacked multi-statement SQL injections.
2. **Control-Plane & Secret-Boundary Drift** — An agent meant only to inspect infrastructure invokes mutating cloud tools (`ec2_terminate_instances`, `terraform_apply`) or secret-exfiltrating calls (`aws_secretsmanager_get_secret_value`, `kms_decrypt`).
3. **Local Credential Leakage** — MCP file/resource tools read `.env`, `~/.aws/credentials`, `~/.ssh/id_rsa`, `.pgpass`, or `terraform.tfstate`, or upstream query/API outputs leak embedded DSN passwords and API tokens back into the LLM context.

`readonly-postgres-cloud-mcp-guard` sits in front of your MCP servers (over stdio JSON-RPC 2.0 or as an embedded library) and enforces **fail-closed** boundaries across all three planes.

---

## Key Features

- **Zero-Dependency Python Core (`mcp_guard`)**: Runs purely on the Python 3 standard library—no `pip install` required.
- **Strict Read-Only PostgreSQL Guardrail**:
  - Comment- and literal-aware SQL tokenizer (handles `--`, nested `/* ... */`, `'...'`, `E'...'`, and PostgreSQL `$tag$...$tag$` dollar-quoting without false positives on string literals).
  - Blocks stacked multi-statements, DML/DDL/DCL keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `TRUNCATE`, `COPY`, `GRANT`, etc.), writable CTEs, `SELECT ... INTO`, `FOR UPDATE` row locks, and `EXPLAIN ANALYZE`.
  - Blocks dangerous PostgreSQL system/filesystem/network functions (`pg_read_file`, `pg_ls_dir`, `lo_export`, `dblink_exec`, `set_config`, `pg_terminate_backend`, `pg_sleep`).
  - Automatically injects a bounded `LIMIT` on unbounded `SELECT` / `WITH` queries and provides `BEGIN TRANSACTION READ ONLY` wrapping.
  - Validates PostgreSQL DSNs to reject inline cleartext passwords.
- **Cloud Control-Plane Isolation**:
  - Classifies MCP tools into `data_plane`, `control_plane`, and `secret_boundary`.
  - Permits read-only verbs (`get_*`, `list_*`, `describe_*`, `query_*`, `status`) while blocking mutating verbs, secret/IAM tools, mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`), and `read_only=false` overrides.
  - Hides blocked tools during `tools/list` discovery so the agent never attempts to invoke them.
- **Local Secret & Config Leak Prevention**:
  - Blocks path traversal (`..`), `.env*` (except `.env.example`/`.env.sample`/`.env.template`), `.ssh/`, `.aws/`, `.kube/`, `.config/gcloud/`, `.pgpass`, `*.pem`, `*.key`, `terraform.tfstate`, and `service-account*.json`.
  - Recursively scans and redacts leaked credentials (Postgres/MySQL/Redis URIs, AWS keys, GitHub tokens, GCP API keys, Slack tokens, Bearer headers, PEM private keys) in both arguments and upstream responses.
- **Live MCP JSON-RPC 2.0 Stdio Proxy + Structured Audit Log**:
  - Drop-in `python -m mcp_guard proxy -- <upstream_mcp_server>` wrapper with JSONL audit events.
- **TypeScript + Next.js Guardrail Console (`src/`)**:
  - Clean TypeScript mirror (`src/lib/guardrail.ts`) and interactive Next.js policy probe UI (`src/app/page.tsx`).

---

## Architecture

```text
+-------------------+       JSON-RPC 2.0 (stdio)       +-----------------------------------+
|   AI Agent / LLM  | <==============================> |   MCPGuardProxy (mcp_guard)       |
+-------------------+                                  |                                   |
                                                       |  1. Secret & Path Boundary Guard  |
                                                       |  2. DSN Inline-Password Check     |
                                                       |  3. Cloud Control-Plane Isolation |
                                                       |  4. Read-Only SQL AST/Token Guard |
                                                       |  5. Outbound Response Redaction   |
                                                       |  6. JSONL Audit Logger            |
                                                       +-----------------+-----------------+
                                                                         |
                                                         Only safe, bounded read-only calls
                                                                         v
                                                       +-----------------------------------+
                                                       | Upstream Postgres / Cloud MCP     |
                                                       +-----------------------------------+
```

---

## Project Structure

```text
readonly-postgres-cloud-mcp-guard/
├── mcp_guard/
│   ├── __init__.py
│   ├── __main__.py        # `python -m mcp_guard` entrypoint
│   ├── cli.py             # CLI commands (check-sql, check-cloud, check-path, redact, proxy)
│   ├── cloud_guard.py     # Control-plane isolation & secret-boundary tool evaluator
│   ├── policy.py          # Fail-closed GuardPolicy & Decision models
│   ├── proxy.py           # JSON-RPC 2.0 MCP stdio proxy & AuditLogger
│   ├── secret_guard.py    # Local secret path blocking & credential redaction
│   └── sql_guard.py       # Read-only PostgreSQL tokenizer, LIMIT injection, DSN validator
├── src/
│   ├── app/
│   │   ├── globals.css
│   │   ├── layout.tsx
│   │   └── page.tsx       # Next.js interactive guardrail inspector UI
│   └── lib/
│       └── guardrail.ts   # TypeScript implementation mirroring core rules
├── tests/
│   ├── test_cloud_guard.py
│   ├── test_proxy_and_cli.py
│   ├── test_secret_guard.py
│   └── test_sql_guard.py
├── policy.example.json
├── pyproject.toml
├── package.json
├── tsconfig.json
├── next.config.ts
├── LICENSE
└── README.md
```

---

## Installation & Quick Start

### Python CLI & Library (Zero Dependencies)

Requires Python 3.10+.

```bash
# Run unit tests
python -m unittest discover -s tests -v

# Check a PostgreSQL query
python -m mcp_guard check-sql "SELECT id, email FROM users"
# [ALLOW] (SQL_READONLY_ALLOW | data_plane) SQL query passed strict read-only inspection.
# Sanitized: SELECT id, email FROM users LIMIT 500

# Block a writable CTE or stacked SQL injection
python -m mcp_guard check-sql "WITH d AS (DELETE FROM users RETURNING id) SELECT * FROM d"
# [BLOCK] (SQL_FORBIDDEN_KEYWORD | data_plane) Forbidden write/admin SQL keyword 'DELETE' detected.

# Check a Cloud MCP tool call
python -m mcp_guard --json check-cloud --tool aws_secretsmanager_get_secret_value
python -m mcp_guard --json check-cloud --tool aws_describe_instances

# Check a local file path or URI
python -m mcp_guard check-path "file:///app/.env.production"

# Redact leaked credentials from text
python -m mcp_guard redact "DSN=postgresql://ro:s3cr3t@db:5432/app AWS=AKIAIOSFODNN7EXAMPLE"
```

### Wrapping an Upstream MCP Server

```bash
python -m mcp_guard --policy policy.example.json proxy -- npx -y @modelcontextprotocol/server-postgres "$READONLY_PG_URL"
```

### TypeScript / Next.js Starter UI

```bash
npm install
npm run dev
```

Open `http://localhost:3000` to test SQL queries, cloud tool names, local secret paths, and response redaction interactively.

---

## License

MIT License — see [LICENSE](./LICENSE).
