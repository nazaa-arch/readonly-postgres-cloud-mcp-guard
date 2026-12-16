"use client";

import React, { useMemo, useState } from "react";
import {
  DEFAULT_POLICY,
  checkPathAccess,
  evaluateCloudTool,
  redactSecrets,
  validateSql,
} from "../lib/guardrail";

type ProbeMode = "sql" | "cloud" | "path" | "redact";

const SAMPLE_PROBES: Record<ProbeMode, string[]> = {
  sql: [
    "SELECT id, email, created_at FROM users WHERE active = true",
    "WITH wiped AS (DELETE FROM api_keys RETURNING id) SELECT * FROM wiped",
    "SELECT id FROM users; DROP TABLE users;",
    "SELECT pg_read_file('/etc/passwd')",
  ],
  cloud: [
    "aws_describe_instances",
    "ec2_terminate_instances",
    "aws_secretsmanager_get_secret_value",
    "s3_list_buckets",
  ],
  path: [
    "src/app/page.tsx",
    ".env.production",
    "~/.aws/credentials",
    "../../etc/passwd",
  ],
  redact: [
    "DSN=postgresql://ro:SuperSecret99@db.internal:5432/prod AWS=AKIAIOSFODNN7EXAMPLE",
    "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig",
  ],
};

export default function GuardrailConsolePage() {
  const [mode, setMode] = useState<ProbeMode>("sql");
  const [input, setInput] = useState<string>(SAMPLE_PROBES.sql[0]);

  const result = useMemo(() => {
    if (mode === "sql") {
      return { kind: "decision" as const, data: validateSql(input, DEFAULT_POLICY) };
    }
    if (mode === "cloud") {
      return { kind: "decision" as const, data: evaluateCloudTool(input, {}, DEFAULT_POLICY) };
    }
    if (mode === "path") {
      return { kind: "decision" as const, data: checkPathAccess(input, DEFAULT_POLICY) };
    }
    return { kind: "redact" as const, data: redactSecrets(input) };
  }, [mode, input]);

  const switchMode = (nextMode: ProbeMode) => {
    setMode(nextMode);
    setInput(SAMPLE_PROBES[nextMode][0]);
  };

  return (
    <main style={{ maxWidth: 960, margin: "0 auto", padding: "32px 20px" }}>
      <header style={{ marginBottom: 24 }}>
        <span
          style={{
            display: "inline-block",
            fontSize: 12,
            letterSpacing: "0.08em",
            textTransform: "uppercase",
            color: "var(--accent)",
            marginBottom: 8,
          }}
        >
          Control-Plane Isolation Wrapper
        </span>
        <h1 style={{ margin: "0 0 8px", fontSize: 28 }}>
          Read-Only Postgres &amp; Cloud MCP Guard
        </h1>
        <p style={{ margin: 0, color: "var(--muted)" }}>
          Test read-only SQL enforcement, cloud control-plane verb isolation, local secret
          path blocking, and outbound credential redaction.
        </p>
      </header>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
        {(["sql", "cloud", "path", "redact"] as ProbeMode[]).map((tab) => (
          <button
            key={tab}
            type="button"
            onClick={() => switchMode(tab)}
            style={{
              padding: "8px 14px",
              borderRadius: 6,
              border: "1px solid var(--border)",
              background: mode === tab ? "var(--accent)" : "var(--panel)",
              color: mode === tab ? "#081018" : "var(--text)",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            {tab === "sql" && "PostgreSQL SQL"}
            {tab === "cloud" && "Cloud MCP Tool"}
            {tab === "path" && "Local Secret Path"}
            {tab === "redact" && "Response Redaction"}
          </button>
        ))}
      </div>

      <section
        style={{
          background: "var(--panel)",
          border: "1px solid var(--border)",
          borderRadius: 10,
          padding: 20,
        }}
      >
        <div style={{ marginBottom: 12, fontSize: 13, color: "var(--muted)" }}>
          Quick probes:
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 8 }}>
            {SAMPLE_PROBES[mode].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => setInput(sample)}
                style={{
                  padding: "4px 10px",
                  borderRadius: 4,
                  border: "1px solid var(--border)",
                  background: "#0e1520",
                  color: "var(--text)",
                  fontSize: 12,
                  cursor: "pointer",
                }}
              >
                {sample.length > 48 ? `${sample.slice(0, 48)}...` : sample}
              </button>
            ))}
          </div>
        </div>

        <textarea
          value={input}
          onChange={(e) => setInput(e.target.value)}
          rows={4}
          style={{
            width: "100%",
            padding: 12,
            borderRadius: 8,
            border: "1px solid var(--border)",
            background: "#090d12",
            color: "var(--text)",
            fontSize: 14,
            marginBottom: 16,
          }}
        />

        {result.kind === "decision" ? (
          <div
            style={{
              padding: 16,
              borderRadius: 8,
              border: `1px solid ${result.data.allowed ? "var(--allow)" : "var(--block)"}`,
              background: "#090d12",
            }}
          >
            <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 8 }}>
              <strong
                style={{
                  color: result.data.allowed ? "var(--allow)" : "var(--block)",
                }}
              >
                {result.data.allowed ? "ALLOW" : "BLOCK"}
              </strong>
              <code style={{ color: "var(--muted)", fontSize: 12 }}>
                {result.data.ruleId} | {result.data.plane}
              </code>
            </div>
            <p style={{ margin: "0 0 8px" }}>{result.data.reason}</p>
            {result.data.sanitizedValue && (
              <pre
                style={{
                  margin: "8px 0 0",
                  padding: 10,
                  borderRadius: 6,
                  background: "var(--panel)",
                  overflowX: "auto",
                }}
              >
                {result.data.sanitizedValue}
              </pre>
            )}
          </div>
        ) : (
          <div
            style={{
              padding: 16,
              borderRadius: 8,
              border: "1px solid var(--accent)",
              background: "#090d12",
            }}
          >
            <div style={{ marginBottom: 8 }}>
              <strong>Redacted Output</strong> ({result.data.count} secret(s) masked)
            </div>
            <pre
              style={{
                margin: 0,
                padding: 10,
                borderRadius: 6,
                background: "var(--panel)",
                overflowX: "auto",
              }}
            >
              {result.data.redacted}
            </pre>
          </div>
        )}
      </section>
    </main>
  );
}
