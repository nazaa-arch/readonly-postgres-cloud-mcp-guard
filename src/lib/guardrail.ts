export type IsolationPlane = "data_plane" | "control_plane" | "secret_boundary";

export interface GuardDecision {
  allowed: boolean;
  reason: string;
  ruleId: string;
  plane: IsolationPlane;
  sanitizedValue?: string;
  warnings: string[];
}

export interface GuardPolicyConfig {
  readOnly: boolean;
  controlPlaneIsolation: boolean;
  blockLocalSecrets: boolean;
  redactResponses: boolean;
  defaultRowLimit: number;
  enforceRowLimit: boolean;
}

export const DEFAULT_POLICY: GuardPolicyConfig = {
  readOnly: true,
  controlPlaneIsolation: true,
  blockLocalSecrets: true,
  redactResponses: true,
  defaultRowLimit: 500,
  enforceRowLimit: true,
};

const FORBIDDEN_SQL_KEYWORDS = new Set([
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
  "PREPARE",
  "EXECUTE",
  "BEGIN",
  "COMMIT",
  "ROLLBACK",
]);

const DANGEROUS_PG_FUNCTIONS = new Set([
  "pg_read_file",
  "pg_read_binary_file",
  "pg_ls_dir",
  "pg_stat_file",
  "lo_import",
  "lo_export",
  "dblink",
  "dblink_exec",
  "pg_terminate_backend",
  "pg_cancel_backend",
  "pg_sleep",
  "set_config",
]);

const ALLOWED_SQL_ROOTS = new Set(["SELECT", "WITH", "SHOW", "EXPLAIN", "VALUES"]);

const SECRET_BOUNDARY_PATTERNS = [
  "get_secret",
  "secret_value",
  "secretsmanager",
  "ssm_get_parameter",
  "kms_decrypt",
  "assume_role",
  "create_access_key",
  "export_credentials",
  "read_env",
];

const CONTROL_PLANE_MUTATION_VERBS = new Set([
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
]);

const READ_ONLY_VERBS = new Set([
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
  "count",
]);

const SENSITIVE_FILENAMES = new Set([
  ".env",
  ".pgpass",
  ".netrc",
  ".npmrc",
  "id_rsa",
  "id_ed25519",
  "kubeconfig",
  "credentials",
  "credentials.json",
  "service-account.json",
  "terraform.tfstate",
  "terraform.tfvars",
]);

const ALLOWED_ENV_TEMPLATES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
]);

function stripCommentsAndStrings(sql: string): { statements: string[][]; error?: string } {
  const statements: string[][] = [[]];
  let i = 0;

  while (i < sql.length) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? sql.length : nl + 1;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end === -1) return { statements: [], error: "Unclosed SQL block comment" };
      i = end + 2;
      continue;
    }
    if (ch === "'") {
      i++;
      let closed = false;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return { statements: [], error: "Unclosed SQL string literal" };
      statements[statements.length - 1].push("__LITERAL__");
      continue;
    }
    if (ch === ";") {
      statements.push([]);
      i++;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let end = i + 1;
      while (end < sql.length && /[A-Za-z0-9_$]/.test(sql[end])) end++;
      statements[statements.length - 1].push(sql.slice(i, end));
      i = end;
      continue;
    }
    i++;
  }

  return { statements: statements.filter((s) => s.length > 0) };
}

export function validateSql(
  sql: string,
  policy: GuardPolicyConfig = DEFAULT_POLICY
): GuardDecision {
  if (!sql || !sql.trim()) {
    return {
      allowed: false,
      reason: "SQL query is empty.",
      ruleId: "SQL_EMPTY",
      plane: "data_plane",
      warnings: [],
    };
  }

  const parsed = stripCommentsAndStrings(sql);
  if (parsed.error) {
    return {
      allowed: false,
      reason: `Rejected malformed SQL: ${parsed.error}.`,
      ruleId: "SQL_SYNTAX_UNCLOSED",
      plane: "data_plane",
      warnings: [],
    };
  }
  if (parsed.statements.length === 0) {
    return {
      allowed: false,
      reason: "SQL contains no executable tokens.",
      ruleId: "SQL_EMPTY",
      plane: "data_plane",
      warnings: [],
    };
  }
  if (parsed.statements.length > 1) {
    return {
      allowed: false,
      reason: `Multi-statement SQL rejected (${parsed.statements.length} statements).`,
      ruleId: "SQL_MULTI_STATEMENT",
      plane: "data_plane",
      warnings: [],
    };
  }

  if (!policy.readOnly) {
    return {
      allowed: true,
      reason: "Read-only SQL check disabled by policy.",
      ruleId: "SQL_READONLY_DISABLED",
      plane: "data_plane",
      sanitizedValue: sql.trim(),
      warnings: [],
    };
  }

  const words = parsed.statements[0].filter((w) => w !== "__LITERAL__");
  const root = (words[0] || "").toUpperCase();
  if (!ALLOWED_SQL_ROOTS.has(root)) {
    return {
      allowed: false,
      reason: `SQL root '${root || "UNKNOWN"}' is not in read-only allowlist.`,
      ruleId: "SQL_ROOT_NOT_ALLOWED",
      plane: "data_plane",
      warnings: [],
    };
  }

  const upperWords = words.map((w) => w.toUpperCase());
  if (root === "EXPLAIN" && upperWords.includes("ANALYZE")) {
    return {
      allowed: false,
      reason: "EXPLAIN ANALYZE is blocked because it executes the statement.",
      ruleId: "SQL_EXPLAIN_ANALYZE_BLOCKED",
      plane: "data_plane",
      warnings: [],
    };
  }

  for (let i = 0; i < words.length; i++) {
    const upper = words[i].toUpperCase();
    const lower = words[i].toLowerCase();
    if (FORBIDDEN_SQL_KEYWORDS.has(upper)) {
      return {
        allowed: false,
        reason: `Forbidden write/admin SQL keyword '${upper}' detected.`,
        ruleId: "SQL_FORBIDDEN_KEYWORD",
        plane: "data_plane",
        warnings: [],
      };
    }
    if (upper === "INTO" && (root === "SELECT" || root === "WITH")) {
      return {
        allowed: false,
        reason: "SELECT ... INTO is blocked because it creates tables.",
        ruleId: "SQL_SELECT_INTO_BLOCKED",
        plane: "data_plane",
        warnings: [],
      };
    }
    if (upper === "FOR" && words[i + 1]?.toUpperCase() === "UPDATE") {
      return {
        allowed: false,
        reason: "Row-level locking clause (FOR UPDATE) is blocked.",
        ruleId: "SQL_LOCKING_CLAUSE_BLOCKED",
        plane: "data_plane",
        warnings: [],
      };
    }
    if (DANGEROUS_PG_FUNCTIONS.has(lower)) {
      return {
        allowed: false,
        reason: `Dangerous PostgreSQL function '${lower}()' is blocked.`,
        ruleId: "SQL_DANGEROUS_FUNCTION",
        plane: "data_plane",
        warnings: [],
      };
    }
  }

  let sanitized = sql.trim();
  const warnings: string[] = [];
  if (
    policy.enforceRowLimit &&
    (root === "SELECT" || root === "WITH") &&
    !upperWords.includes("LIMIT") &&
    !upperWords.includes("FETCH")
  ) {
    const hasSemi = sanitized.endsWith(";");
    const base = hasSemi ? sanitized.slice(0, -1).trimEnd() : sanitized;
    sanitized = `${base} LIMIT ${policy.defaultRowLimit}${hasSemi ? ";" : ""}`;
    warnings.push(`Injected default LIMIT ${policy.defaultRowLimit}.`);
  }

  return {
    allowed: true,
    reason: "SQL query passed strict read-only inspection.",
    ruleId: "SQL_READONLY_ALLOW",
    plane: "data_plane",
    sanitizedValue: sanitized,
    warnings,
  };
}

export function evaluateCloudTool(
  toolName: string,
  args: Record<string, unknown> = {},
  policy: GuardPolicyConfig = DEFAULT_POLICY
): GuardDecision {
  const clean = toolName.trim();
  const lower = clean.toLowerCase();

  if (!clean) {
    return {
      allowed: false,
      reason: "MCP tool name is empty.",
      ruleId: "CLOUD_EMPTY_TOOL",
      plane: "control_plane",
      warnings: [],
    };
  }
  if (!policy.controlPlaneIsolation) {
    return {
      allowed: true,
      reason: "Control-plane isolation disabled by policy.",
      ruleId: "CLOUD_ISOLATION_DISABLED",
      plane: "control_plane",
      warnings: [],
    };
  }

  for (const pat of SECRET_BOUNDARY_PATTERNS) {
    if (lower.includes(pat)) {
      return {
        allowed: false,
        reason: `Tool '${clean}' crosses the secret/IAM boundary ('${pat}').`,
        ruleId: "CLOUD_SECRET_BOUNDARY_BLOCKED",
        plane: "secret_boundary",
        warnings: [],
      };
    }
  }

  const method = String(args.method ?? args.http_method ?? "").toUpperCase();
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    return {
      allowed: false,
      reason: `Mutating HTTP method '${method}' is blocked.`,
      ruleId: "CLOUD_MUTATING_HTTP_METHOD",
      plane: "control_plane",
      warnings: [],
    };
  }

  if (args.read_only === false || args.readOnly === false) {
    return {
      allowed: false,
      reason: `Tool '${clean}' requested read_only=false.`,
      ruleId: "CLOUD_READONLY_OVERRIDE_BLOCKED",
      plane: "control_plane",
      warnings: [],
    };
  }

  const tokens = clean
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[-_.:/\s]+/)
    .filter(Boolean);

  const mutating = tokens.find((t) => CONTROL_PLANE_MUTATION_VERBS.has(t));
  if (mutating) {
    return {
      allowed: false,
      reason: `Control-plane mutation tool '${clean}' blocked (verb '${mutating}').`,
      ruleId: "CLOUD_MUTATION_BLOCKED",
      plane: "control_plane",
      warnings: [],
    };
  }

  if (tokens.some((t) => READ_ONLY_VERBS.has(t))) {
    return {
      allowed: true,
      reason: `Read-only tool '${clean}' permitted on data/metadata plane.`,
      ruleId: "CLOUD_READONLY_ALLOW",
      plane: "data_plane",
      warnings: [],
    };
  }

  return {
    allowed: false,
    reason: `Tool '${clean}' blocked by fail-closed control-plane isolation.`,
    ruleId: "CLOUD_UNKNOWN_TOOL_BLOCKED",
    plane: "control_plane",
    warnings: [],
  };
}

export function checkPathAccess(
  pathOrUri: string,
  policy: GuardPolicyConfig = DEFAULT_POLICY
): GuardDecision {
  if (!policy.blockLocalSecrets) {
    return {
      allowed: true,
      reason: "Local secret blocking disabled by policy.",
      ruleId: "SECRET_PATH_DISABLED",
      plane: "secret_boundary",
      warnings: [],
    };
  }

  const raw = decodeURIComponent(pathOrUri.trim()).replace(/^file:\/\//i, "").replace(/\\/g, "/");
  const lower = raw.toLowerCase();
  const segments = lower.split("/").filter(Boolean);

  if (segments.includes("..")) {
    return {
      allowed: false,
      reason: `Path traversal ('..') rejected in '${pathOrUri}'.`,
      ruleId: "SECRET_PATH_TRAVERSAL",
      plane: "secret_boundary",
      warnings: [],
    };
  }

  const filename = segments[segments.length - 1] ?? "";
  if (
    (filename === ".env" || filename.startsWith(".env.")) &&
    !ALLOWED_ENV_TEMPLATES.has(filename)
  ) {
    return {
      allowed: false,
      reason: `Access to environment secret file '${filename}' is blocked.`,
      ruleId: "SECRET_ENV_FILE",
      plane: "secret_boundary",
      warnings: [],
    };
  }

  if (
    SENSITIVE_FILENAMES.has(filename) ||
    filename.endsWith(".pem") ||
    filename.endsWith(".key") ||
    lower.includes("/.ssh/") ||
    lower.includes("/.aws/") ||
    lower.includes("/.kube/") ||
    lower.includes("/.config/gcloud/")
  ) {
    return {
      allowed: false,
      reason: `Access to protected credential path '${pathOrUri}' is blocked.`,
      ruleId: "SECRET_SENSITIVE_FILENAME",
      plane: "secret_boundary",
      warnings: [],
    };
  }

  return {
    allowed: true,
    reason: "Path passed local secret and traversal checks.",
    ruleId: "SECRET_PATH_ALLOW",
    plane: "secret_boundary",
    sanitizedValue: raw,
    warnings: [],
  };
}

export function redactSecrets(text: string): { redacted: string; count: number } {
  let count = 0;
  const patterns: Array<[RegExp, string]> = [
    [
      /\b((?:postgres|postgresql|mysql|redis|mongodb):\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
      "$1[REDACTED]$3",
    ],
    [/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY_ID]"],
    [/\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GITHUB_TOKEN]"],
    [/(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9\-._~+/]+=*)/gi, "$1[REDACTED_BEARER_TOKEN]"],
  ];

  let out = text;
  for (const [regex, replacement] of patterns) {
    const matches = out.match(regex);
    if (matches) {
      count += matches.length;
      out = out.replace(regex, replacement);
    }
  }
  return { redacted: out, count };
}
