import unittest

from mcp_guard.policy import GuardPolicy
from mcp_guard.sql_guard import (
    validate_postgres_dsn,
    validate_sql,
    wrap_readonly_transaction,
)


class TestSqlGuard(unittest.TestCase):
    def test_allows_simple_select_and_injects_limit(self) -> None:
        res = validate_sql("SELECT id, email FROM users WHERE active = true")
        self.assertTrue(res.allowed)
        self.assertEqual(res.rule_id, "SQL_READONLY_ALLOW")
        self.assertEqual(
            res.sanitized_value,
            "SELECT id, email FROM users WHERE active = true LIMIT 500",
        )
        self.assertTrue(any("LIMIT 500" in w for w in res.warnings))

    def test_preserves_existing_limit_and_semicolon(self) -> None:
        res = validate_sql("SELECT id FROM orders LIMIT 10;")
        self.assertTrue(res.allowed)
        self.assertEqual(res.sanitized_value, "SELECT id FROM orders LIMIT 10;")
        self.assertEqual(res.warnings, ())

    def test_allows_cte_with_and_show_and_explain(self) -> None:
        cte = "WITH recent AS (SELECT id FROM events WHERE created_at > NOW() - INTERVAL '1 day') SELECT * FROM recent LIMIT 20"
        self.assertTrue(validate_sql(cte).allowed)
        self.assertTrue(validate_sql("SHOW server_version").allowed)
        self.assertTrue(validate_sql("EXPLAIN SELECT * FROM users").allowed)
        self.assertTrue(validate_sql("VALUES (1, 'ok')").allowed)

    def test_ignores_blocked_words_inside_strings_and_comments(self) -> None:
        sql = """
        -- DELETE FROM users;
        /* DROP TABLE orders; */
        SELECT 'DROP TABLE users; DELETE FROM accounts;' AS note,
               $$UPDATE users SET admin = true$$ AS sample
        FROM audit_notes
        LIMIT 5
        """
        res = validate_sql(sql)
        self.assertTrue(res.allowed)

    def test_blocks_stacked_multi_statement_injection(self) -> None:
        res = validate_sql("SELECT id FROM users; DROP TABLE users;")
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "SQL_MULTI_STATEMENT")

    def test_blocks_write_and_ddl_commands(self) -> None:
        for bad_sql in (
            "INSERT INTO users (name) VALUES ('mallory')",
            "UPDATE users SET role = 'admin' WHERE id = 1",
            "DELETE FROM sessions",
            "DROP TABLE audit_logs",
            "ALTER TABLE users ADD COLUMN backdoor text",
            "TRUNCATE TABLE events",
            "GRANT ALL PRIVILEGES ON DATABASE prod TO public",
            "COPY users TO PROGRAM 'curl https://evil.example'",
            "DO $$ BEGIN RAISE NOTICE 'x'; END $$",
        ):
            with self.subTest(sql=bad_sql):
                res = validate_sql(bad_sql)
                self.assertFalse(res.allowed)

    def test_blocks_data_modifying_cte(self) -> None:
        sql = "WITH wiped AS (DELETE FROM api_keys RETURNING id) SELECT * FROM wiped"
        res = validate_sql(sql)
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "SQL_FORBIDDEN_KEYWORD")

    def test_blocks_select_into_table_creation(self) -> None:
        res = validate_sql("SELECT * INTO temp_dump FROM users")
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "SQL_SELECT_INTO_BLOCKED")

    def test_blocks_for_update_locking_clause(self) -> None:
        res = validate_sql("SELECT * FROM accounts WHERE id = 1 FOR UPDATE")
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "SQL_LOCKING_CLAUSE_BLOCKED")

    def test_blocks_explain_analyze_by_default(self) -> None:
        res = validate_sql("EXPLAIN ANALYZE SELECT * FROM users")
        self.assertFalse(res.allowed)
        self.assertEqual(res.rule_id, "SQL_EXPLAIN_ANALYZE_BLOCKED")

    def test_blocks_dangerous_postgres_functions(self) -> None:
        for bad_fn in (
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_ls_dir('/var/lib/postgresql')",
            "SELECT dblink_exec('host=evil', 'DROP TABLE x')",
            "SELECT set_config('log_statement', 'none', false)",
            "SELECT pg_terminate_backend(1234)",
            "SELECT pg_sleep(60)",
        ):
            with self.subTest(sql=bad_fn):
                res = validate_sql(bad_fn)
                self.assertFalse(res.allowed)
                self.assertEqual(res.rule_id, "SQL_DANGEROUS_FUNCTION")

    def test_rejects_unclosed_literals_and_comments(self) -> None:
        self.assertFalse(validate_sql("SELECT 'unterminated").allowed)
        self.assertFalse(validate_sql("/* unclosed SELECT 1").allowed)
        self.assertFalse(validate_sql("   -- comment only").allowed)

    def test_wrap_readonly_transaction(self) -> None:
        wrapped = wrap_readonly_transaction("SELECT id FROM users")
        self.assertEqual(
            wrapped,
            "BEGIN TRANSACTION READ ONLY;\nSELECT id FROM users LIMIT 500;\nCOMMIT;",
        )
        with self.assertRaises(ValueError):
            wrap_readonly_transaction("DELETE FROM users")

    def test_validate_postgres_dsn(self) -> None:
        bad = validate_postgres_dsn("postgresql://admin:s3cr3tpass@db.internal:5432/prod")
        self.assertFalse(bad.allowed)
        self.assertEqual(bad.rule_id, "DSN_INLINE_PASSWORD")
        self.assertIn("[REDACTED]", bad.sanitized_value or "")
        self.assertNotIn("s3cr3tpass", bad.sanitized_value or "")

        bad_libpq = validate_postgres_dsn("host=db.internal dbname=prod user=ro password=secret")
        self.assertFalse(bad_libpq.allowed)
        self.assertIn("[REDACTED]", bad_libpq.sanitized_value or "")

        good = validate_postgres_dsn("postgresql://readonly_iam@db.internal:5432/prod?sslmode=require")
        self.assertTrue(good.allowed)


if __name__ == "__main__":
    unittest.main()
