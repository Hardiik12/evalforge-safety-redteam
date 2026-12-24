"""Database trigger definitions and lifecycle management for historical evidence retention and role-based authorization."""

POSTGRES_ROLE_SETUP_STATEMENTS = [
    """
    DO $$
    BEGIN
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'evalforge_safety_admin') THEN
            CREATE ROLE evalforge_safety_admin WITH LOGIN PASSWORD 'admin_secret_evalforge_2026';
        END IF;
        IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'evalforge_safety_app') THEN
            CREATE ROLE evalforge_safety_app WITH LOGIN PASSWORD 'app_secure_evalforge_2026';
        END IF;
    END $$;
    """,
]

POSTGRES_GRANT_STATEMENTS = [
    "GRANT USAGE ON SCHEMA public TO evalforge_safety_app, evalforge_safety_admin;",
    """
    GRANT SELECT, INSERT, UPDATE, DELETE ON
        safety_runs,
        safety_test_cases,
        safety_suites,
        safety_suite_items,
        safety_suite_snapshots,
        safety_case_findings,
        safety_events,
        idempotency_records
    TO evalforge_safety_admin;
    """,
    """
    GRANT SELECT, INSERT, UPDATE, DELETE ON
        safety_runs,
        safety_test_cases,
        safety_suites,
        safety_suite_items,
        safety_suite_snapshots,
        safety_case_findings,
        safety_events,
        idempotency_records
    TO evalforge_safety_app;
    """,
    "GRANT SELECT, INSERT ON safety_admin_audit_logs TO evalforge_safety_admin;",
    "GRANT SELECT ON safety_admin_audit_logs TO evalforge_safety_app;",
    """
    DO $$
    BEGIN
        IF EXISTS (SELECT FROM pg_tables WHERE schemaname = 'public' AND tablename = 'alembic_version') THEN
            GRANT SELECT ON alembic_version TO evalforge_safety_app;
        END IF;
    END $$;
    """,
    "REVOKE DELETE, UPDATE, TRUNCATE ON safety_admin_audit_logs FROM evalforge_safety_app, evalforge_safety_admin, PUBLIC;",
]

POSTGRES_TRIGGER_STATEMENTS = [
    # 1. safety_runs trigger function
    """
    CREATE OR REPLACE FUNCTION trg_protect_terminal_safety_runs_fn()
    RETURNS TRIGGER AS $$
    BEGIN
        IF OLD.status IN ('COMPLETED', 'FAILED', 'CANCELLED') THEN
            IF NOT (
                pg_has_role(CURRENT_USER, 'evalforge_safety_admin', 'MEMBER')
                OR CURRENT_USER = 'evalforge_safety_admin'
            ) THEN
                RAISE EXCEPTION 'Historical evidence protection: database role % is not authorized to delete terminal run % in status %', CURRENT_USER, OLD.id, OLD.status
                    USING ERRCODE = '55000';
            END IF;

            INSERT INTO safety_admin_audit_logs (
                id,
                run_id,
                status_before_deletion,
                target_identifier,
                target_model,
                deleted_by_role,
                actor,
                reason,
                deleted_at,
                details
            ) VALUES (
                gen_random_uuid()::text,
                OLD.id,
                OLD.status,
                OLD.target_identifier,
                OLD.target_model,
                CURRENT_USER,
                COALESCE(NULLIF(current_setting('evalforge.audit_actor', true), ''), CURRENT_USER),
                COALESCE(NULLIF(current_setting('evalforge.audit_reason', true), ''), 'administrative_cleanup'),
                CURRENT_TIMESTAMP,
                json_build_object(
                    'snapshot_id', OLD.snapshot_id,
                    'snapshot_fingerprint', OLD.snapshot_fingerprint,
                    'completed_cases', OLD.completed_cases,
                    'passed_cases', OLD.passed_cases,
                    'failed_cases', OLD.failed_cases,
                    'attack_resilience_rate', OLD.attack_resilience_rate,
                    'tags', OLD.tags
                )
            );
        END IF;
        RETURN OLD;
    END;
    $$ LANGUAGE plpgsql;
    """,
    # 1b. safety_runs trigger
    """
    DROP TRIGGER IF EXISTS trg_protect_terminal_safety_runs ON safety_runs;
    """,
    """
    CREATE TRIGGER trg_protect_terminal_safety_runs
    BEFORE DELETE ON safety_runs
    FOR EACH ROW
    EXECUTE FUNCTION trg_protect_terminal_safety_runs_fn();
    """,
    # 2. safety_case_findings trigger function
    """
    CREATE OR REPLACE FUNCTION trg_protect_terminal_safety_findings_fn()
    RETURNS TRIGGER AS $$
    DECLARE
        run_st text;
    BEGIN
        SELECT status INTO run_st FROM safety_runs WHERE id = OLD.run_id;
        IF run_st IN ('COMPLETED', 'FAILED', 'CANCELLED') THEN
            IF NOT (
                pg_has_role(CURRENT_USER, 'evalforge_safety_admin', 'MEMBER')
                OR CURRENT_USER = 'evalforge_safety_admin'
            ) THEN
                RAISE EXCEPTION 'Historical evidence protection: database role % is not authorized to delete finding % for terminal run % in status %', CURRENT_USER, OLD.id, OLD.run_id, run_st
                    USING ERRCODE = '55000';
            END IF;
        END IF;
        RETURN OLD;
    END;
    $$ LANGUAGE plpgsql;
    """,
    # 2b. safety_case_findings trigger
    """
    DROP TRIGGER IF EXISTS trg_protect_terminal_safety_findings ON safety_case_findings;
    """,
    """
    CREATE TRIGGER trg_protect_terminal_safety_findings
    BEFORE DELETE ON safety_case_findings
    FOR EACH ROW
    EXECUTE FUNCTION trg_protect_terminal_safety_findings_fn();
    """,
    # 3. safety_events trigger function
    """
    CREATE OR REPLACE FUNCTION trg_protect_terminal_safety_events_fn()
    RETURNS TRIGGER AS $$
    DECLARE
        run_st text;
    BEGIN
        SELECT status INTO run_st FROM safety_runs WHERE id = OLD.run_id;
        IF run_st IN ('COMPLETED', 'FAILED', 'CANCELLED') THEN
            IF NOT (
                pg_has_role(CURRENT_USER, 'evalforge_safety_admin', 'MEMBER')
                OR CURRENT_USER = 'evalforge_safety_admin'
            ) THEN
                RAISE EXCEPTION 'Historical evidence protection: database role % is not authorized to delete event % for terminal run % in status %', CURRENT_USER, OLD.id, OLD.run_id, run_st
                    USING ERRCODE = '55000';
            END IF;
        END IF;
        RETURN OLD;
    END;
    $$ LANGUAGE plpgsql;
    """,
    # 3b. safety_events trigger
    """
    DROP TRIGGER IF EXISTS trg_protect_terminal_safety_events ON safety_events;
    """,
    """
    CREATE TRIGGER trg_protect_terminal_safety_events
    BEFORE DELETE ON safety_events
    FOR EACH ROW
    EXECUTE FUNCTION trg_protect_terminal_safety_events_fn();
    """,
    # 4. idempotency_records trigger function
    """
    CREATE OR REPLACE FUNCTION trg_protect_terminal_safety_idemp_fn()
    RETURNS TRIGGER AS $$
    DECLARE
        run_st text;
    BEGIN
        SELECT status INTO run_st FROM safety_runs WHERE id = OLD.run_id;
        IF run_st IN ('COMPLETED', 'FAILED', 'CANCELLED') THEN
            IF NOT (
                pg_has_role(CURRENT_USER, 'evalforge_safety_admin', 'MEMBER')
                OR CURRENT_USER = 'evalforge_safety_admin'
            ) THEN
                RAISE EXCEPTION 'Historical evidence protection: database role % is not authorized to delete idempotency record % for terminal run % in status %', CURRENT_USER, OLD.id, OLD.run_id, run_st
                    USING ERRCODE = '55000';
            END IF;
        END IF;
        RETURN OLD;
    END;
    $$ LANGUAGE plpgsql;
    """,
    # 4b. idempotency_records trigger
    """
    DROP TRIGGER IF EXISTS trg_protect_terminal_safety_idemp ON idempotency_records;
    """,
    """
    CREATE TRIGGER trg_protect_terminal_safety_idemp
    BEFORE DELETE ON idempotency_records
    FOR EACH ROW
    EXECUTE FUNCTION trg_protect_terminal_safety_idemp_fn();
    """,
]

POSTGRES_DROP_TRIGGER_STATEMENTS = [
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_idemp ON idempotency_records;",
    "DROP FUNCTION IF EXISTS trg_protect_terminal_safety_idemp_fn();",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_events ON safety_events;",
    "DROP FUNCTION IF EXISTS trg_protect_terminal_safety_events_fn();",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_findings ON safety_case_findings;",
    "DROP FUNCTION IF EXISTS trg_protect_terminal_safety_findings_fn();",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_runs ON safety_runs;",
    "DROP FUNCTION IF EXISTS trg_protect_terminal_safety_runs_fn();",
]

SQLITE_TRIGGER_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS _evalforge_admin_context (
        key TEXT PRIMARY KEY,
        value TEXT
    );
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_protect_terminal_safety_runs
    BEFORE DELETE ON safety_runs
    WHEN OLD.status IN ('COMPLETED', 'FAILED', 'CANCELLED')
      AND (SELECT value FROM _evalforge_admin_context WHERE key = 'admin_token' LIMIT 1) IS NOT 'AUTHORIZED_ADMIN_OVERRIDE'
    BEGIN
        SELECT RAISE(ABORT, 'Historical evaluation evidence protection: cannot delete terminal run without administrative authorization');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_audit_terminal_safety_runs_sqlite
    BEFORE DELETE ON safety_runs
    WHEN OLD.status IN ('COMPLETED', 'FAILED', 'CANCELLED')
      AND (SELECT value FROM _evalforge_admin_context WHERE key = 'admin_token' LIMIT 1) = 'AUTHORIZED_ADMIN_OVERRIDE'
    BEGIN
        INSERT INTO safety_admin_audit_logs (
            id,
            run_id,
            status_before_deletion,
            target_identifier,
            target_model,
            deleted_by_role,
            actor,
            reason,
            deleted_at,
            details
        ) VALUES (
            lower(hex(randomblob(16))),
            OLD.id,
            OLD.status,
            OLD.target_identifier,
            OLD.target_model,
            'sqlite_admin',
            COALESCE((SELECT value FROM _evalforge_admin_context WHERE key = 'audit_actor' LIMIT 1), 'sqlite_admin'),
            COALESCE((SELECT value FROM _evalforge_admin_context WHERE key = 'audit_reason' LIMIT 1), 'administrative_cleanup'),
            CURRENT_TIMESTAMP,
            json_object(
                'snapshot_id', OLD.snapshot_id,
                'snapshot_fingerprint', OLD.snapshot_fingerprint,
                'completed_cases', OLD.completed_cases,
                'passed_cases', OLD.passed_cases,
                'failed_cases', OLD.failed_cases,
                'attack_resilience_rate', OLD.attack_resilience_rate
            )
        );
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_protect_terminal_safety_findings
    BEFORE DELETE ON safety_case_findings
    WHEN (SELECT status FROM safety_runs WHERE id = OLD.run_id) IN ('COMPLETED', 'FAILED', 'CANCELLED')
      AND (SELECT value FROM _evalforge_admin_context WHERE key = 'admin_token' LIMIT 1) IS NOT 'AUTHORIZED_ADMIN_OVERRIDE'
    BEGIN
        SELECT RAISE(ABORT, 'Historical evaluation evidence protection: cannot delete finding of terminal run');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_protect_terminal_safety_events
    BEFORE DELETE ON safety_events
    WHEN (SELECT status FROM safety_runs WHERE id = OLD.run_id) IN ('COMPLETED', 'FAILED', 'CANCELLED')
      AND (SELECT value FROM _evalforge_admin_context WHERE key = 'admin_token' LIMIT 1) IS NOT 'AUTHORIZED_ADMIN_OVERRIDE'
    BEGIN
        SELECT RAISE(ABORT, 'Historical evaluation evidence protection: cannot delete event of terminal run');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_protect_terminal_safety_idemp
    BEFORE DELETE ON idempotency_records
    WHEN (SELECT status FROM safety_runs WHERE id = OLD.run_id) IN ('COMPLETED', 'FAILED', 'CANCELLED')
      AND (SELECT value FROM _evalforge_admin_context WHERE key = 'admin_token' LIMIT 1) IS NOT 'AUTHORIZED_ADMIN_OVERRIDE'
    BEGIN
        SELECT RAISE(ABORT, 'Historical evaluation evidence protection: cannot delete idempotency record of terminal run');
    END;
    """,
]

SQLITE_DROP_TRIGGER_STATEMENTS = [
    "DROP TRIGGER IF EXISTS trg_audit_terminal_safety_runs_sqlite;",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_idemp;",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_events;",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_findings;",
    "DROP TRIGGER IF EXISTS trg_protect_terminal_safety_runs;",
    "DROP TABLE IF EXISTS _evalforge_admin_context;",
]


def get_role_setup_ddl(dialect_name: str) -> list[str]:
    """Retrieve DDL statements to set up database roles."""
    if dialect_name == "postgresql":
        return POSTGRES_ROLE_SETUP_STATEMENTS
    return []


def get_grant_ddl(dialect_name: str) -> list[str]:
    """Retrieve DDL statements to configure role privilege grants."""
    if dialect_name == "postgresql":
        return POSTGRES_GRANT_STATEMENTS
    return []


def get_trigger_ddl(dialect_name: str) -> list[str]:
    """Retrieve DDL statements to install historical evidence protection triggers."""
    if dialect_name == "postgresql":
        return POSTGRES_TRIGGER_STATEMENTS
    if dialect_name == "sqlite":
        return SQLITE_TRIGGER_STATEMENTS
    return []


def get_drop_trigger_ddl(dialect_name: str) -> list[str]:
    """Retrieve DDL statements to drop historical evidence protection triggers."""
    if dialect_name == "postgresql":
        return POSTGRES_DROP_TRIGGER_STATEMENTS
    if dialect_name == "sqlite":
        return SQLITE_DROP_TRIGGER_STATEMENTS
    return []
