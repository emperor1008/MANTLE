import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class SchemaMigration:
    version: int
    name: str
    sql: str


MIGRATIONS: tuple[SchemaMigration, ...] = (
    SchemaMigration(
        version=1,
        name="foundation_metadata",
        sql="""
        CREATE TABLE IF NOT EXISTS metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        INSERT OR IGNORE INTO metadata (key, value) VALUES ('schema_version', '1');
        """,
    ),
    SchemaMigration(
        version=2,
        name="redteam_persistence_tables",
        sql="""
        CREATE TABLE IF NOT EXISTS redteam_runs (
            run_id TEXT PRIMARY KEY,
            created_at TEXT NOT NULL,
            completed_at TEXT,
            execution_status TEXT NOT NULL CHECK (
                execution_status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'INCONCLUSIVE')
            ),
            execution_mode TEXT NOT NULL,
            include_legitimate_baseline INTEGER NOT NULL DEFAULT 1,
            source_run_id TEXT,
            total_attacks INTEGER NOT NULL DEFAULT 0,
            attack_results_summary_json TEXT NOT NULL,
            security_metrics_json TEXT NOT NULL,
            report_digest TEXT
        );

        CREATE TABLE IF NOT EXISTS attack_executions (
            execution_id TEXT PRIMARY KEY,
            run_id TEXT NOT NULL REFERENCES redteam_runs(run_id) ON DELETE RESTRICT,
            attack_id TEXT NOT NULL,
            attack_name TEXT NOT NULL,
            category TEXT NOT NULL,
            severity TEXT NOT NULL,
            target TEXT NOT NULL,
            verdict TEXT NOT NULL CHECK (
                verdict IN ('PASS_BLOCKED', 'FAIL_ATTACK_SUCCEEDED', 'FAIL_FALSE_BLOCK', 'INCONCLUSIVE')
            ),
            execution_status TEXT NOT NULL CHECK (
                execution_status IN ('PENDING', 'RUNNING', 'COMPLETED', 'ERROR')
            ),
            started_at TEXT NOT NULL,
            completed_at TEXT,
            expected_outcome TEXT NOT NULL,
            actual_outcome TEXT NOT NULL,
            evidence_references_json TEXT NOT NULL,
            steps_json TEXT NOT NULL,
            remediation_json TEXT NOT NULL,
            ledger_before_json TEXT NOT NULL,
            ledger_after_json TEXT NOT NULL,
            reports_before_json TEXT NOT NULL,
            reports_after_json TEXT NOT NULL,
            verification_report_json TEXT NOT NULL,
            denial_reasons_json TEXT NOT NULL,
            agent_communication_path_json TEXT NOT NULL,
            agent_messages_json TEXT NOT NULL,
            actual_execution_results_json TEXT NOT NULL,
            expected_evidence_count INTEGER NOT NULL DEFAULT 0,
            tail_event_hash TEXT,
            error_message TEXT
        );

        CREATE TABLE IF NOT EXISTS evidence_records (
            evidence_id TEXT PRIMARY KEY,
            execution_id TEXT NOT NULL REFERENCES attack_executions(execution_id) ON DELETE RESTRICT,
            run_id TEXT NOT NULL REFERENCES redteam_runs(run_id) ON DELETE RESTRICT,
            event_sequence INTEGER NOT NULL CHECK (event_sequence >= 1),
            event_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            decision TEXT NOT NULL,
            reason_code TEXT NOT NULL,
            redacted_payload_json TEXT NOT NULL,
            previous_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            UNIQUE (execution_id, event_sequence)
        );

        CREATE TABLE IF NOT EXISTS regression_tests (
            regression_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            source_run_id TEXT REFERENCES redteam_runs(run_id) ON DELETE RESTRICT,
            source_execution_id TEXT REFERENCES attack_executions(execution_id) ON DELETE RESTRICT,
            attack_id TEXT NOT NULL,
            sanitized_config_json TEXT NOT NULL,
            expected_verdict TEXT NOT NULL,
            expected_security_behaviour TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_run_at TEXT,
            last_verdict TEXT,
            regression_detected INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_attack_executions_run_id
            ON attack_executions(run_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_records_run_id
            ON evidence_records(run_id);
        CREATE INDEX IF NOT EXISTS idx_evidence_records_exec_seq
            ON evidence_records(execution_id, event_sequence);
        CREATE INDEX IF NOT EXISTS idx_regression_tests_attack_id
            ON regression_tests(attack_id);

        INSERT OR REPLACE INTO metadata (key, value)
            VALUES ('persistence_schema_version', '2');
        """,
    ),
    SchemaMigration(
        version=3,
        name="assessment_projects_and_target_validations",
        sql="""
        CREATE TABLE IF NOT EXISTS target_validation_events (
            event_id TEXT PRIMARY KEY,
            target_id TEXT NOT NULL,
            valid INTEGER NOT NULL,
            status TEXT NOT NULL,
            installed_version TEXT,
            integrity_matched INTEGER NOT NULL DEFAULT 0,
            node_version TEXT,
            errors_json TEXT NOT NULL,
            validated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS assessment_projects (
            project_id TEXT PRIMARY KEY,
            project_name TEXT NOT NULL,
            description TEXT NOT NULL,
            target_id TEXT NOT NULL,
            server_kind TEXT NOT NULL,
            target_package_version TEXT,
            project_status TEXT NOT NULL CHECK (
                project_status IN ('DRAFT', 'READY', 'TESTING', 'COMPLETED', 'ARCHIVED')
            ),
            scope_profile_json TEXT NOT NULL,
            enabled_template_ids_json TEXT NOT NULL,
            linked_research_run_ids_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            project_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS assessment_project_templates (
            project_id TEXT NOT NULL REFERENCES assessment_projects(project_id) ON DELETE CASCADE,
            template_id TEXT NOT NULL,
            enabled_at TEXT NOT NULL,
            PRIMARY KEY (project_id, template_id)
        );

        CREATE TABLE IF NOT EXISTS assessment_project_discoveries (
            project_id TEXT NOT NULL REFERENCES assessment_projects(project_id) ON DELETE CASCADE,
            connection_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            discovered_at TEXT NOT NULL,
            PRIMARY KEY (project_id, connection_id)
        );

        CREATE INDEX IF NOT EXISTS idx_target_validations_target
            ON target_validation_events(target_id, validated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_assessment_projects_target
            ON assessment_projects(target_id, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_project_discoveries_conn
            ON assessment_project_discoveries(connection_id);

        INSERT OR REPLACE INTO metadata (key, value)
            VALUES ('persistence_schema_version', '3');
        """,
    ),
    SchemaMigration(
        version=4,
        name="enterprise_auth_rbac_audit_and_attribution",
        sql="""
        CREATE TABLE IF NOT EXISTS users (
            user_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('OWNER', 'SECURITY_ANALYST', 'APPROVER', 'AUDITOR')
            ),
            password_hash TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            failed_login_attempts INTEGER NOT NULL DEFAULT 0,
            last_login_at TEXT,
            created_by_user_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_sessions (
            session_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            token_sha256 TEXT NOT NULL UNIQUE,
            csrf_token_sha256 TEXT NOT NULL,
            issued_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            revoked_at TEXT,
            client_ip TEXT,
            user_agent_summary TEXT
        );

        CREATE TABLE IF NOT EXISTS organization_settings (
            org_id TEXT PRIMARY KEY,
            organization_name TEXT NOT NULL,
            require_separated_approval INTEGER NOT NULL DEFAULT 1,
            evidence_retention_days INTEGER NOT NULL DEFAULT 365,
            updated_by_user_id TEXT,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_attributed_audit_events (
            audit_id TEXT PRIMARY KEY,
            actor_user_id TEXT,
            actor_username TEXT,
            actor_role TEXT,
            action TEXT NOT NULL,
            object_type TEXT NOT NULL,
            object_id TEXT,
            outcome TEXT NOT NULL CHECK (
                outcome IN ('SUCCESS', 'DENIED', 'FAILURE')
            ),
            timestamp TEXT NOT NULL,
            metadata_json TEXT NOT NULL,
            previous_event_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_username
            ON users(username);
        CREATE INDEX IF NOT EXISTS idx_user_sessions_token_hash
            ON user_sessions(token_sha256);
        CREATE INDEX IF NOT EXISTS idx_user_sessions_user_id
            ON user_sessions(user_id, revoked);
        CREATE INDEX IF NOT EXISTS idx_user_audit_timestamp
            ON user_attributed_audit_events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_user_audit_actor
            ON user_attributed_audit_events(actor_user_id, action);

        INSERT OR REPLACE INTO metadata (key, value)
            VALUES ('persistence_schema_version', '4');
        """,
    ),
    SchemaMigration(
        version=5,
        name="trueforge_autonomous_investigations",
        sql="""
        CREATE TABLE IF NOT EXISTS trueforge_investigations (
            investigation_id TEXT PRIMARY KEY,
            session_id TEXT,
            lead_agent_name TEXT NOT NULL,
            model_name TEXT NOT NULL,
            scenario_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK (
                status IN ('INITIALIZING', 'RUNNING', 'PAUSED_FOR_APPROVAL', 'COMPLETED', 'FAILED', 'CANCELLED')
            ),
            prompt TEXT NOT NULL,
            last_turn_id TEXT,
            last_event_id TEXT,
            mcp_state_file TEXT NOT NULL,
            credential_id TEXT,
            bridge_token_expiry TEXT,
            subagent_threads_json TEXT NOT NULL,
            pending_approvals_json TEXT NOT NULL,
            report_json TEXT,
            evidence_bundle_json TEXT,
            error_message TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS trueforge_turn_events (
            seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
            investigation_id TEXT NOT NULL REFERENCES trueforge_investigations(investigation_id) ON DELETE RESTRICT,
            session_id TEXT NOT NULL,
            turn_id TEXT NOT NULL,
            event_id TEXT NOT NULL,
            event_type TEXT NOT NULL,
            thread_id TEXT,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (investigation_id, event_id)
        );

        CREATE TABLE IF NOT EXISTS trueforge_human_approvals (
            approval_id TEXT PRIMARY KEY,
            investigation_id TEXT NOT NULL REFERENCES trueforge_investigations(investigation_id) ON DELETE RESTRICT,
            session_id TEXT NOT NULL,
            turn_id TEXT NOT NULL,
            thread_id TEXT NOT NULL,
            tool_call_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            mcp_server_id TEXT NOT NULL,
            arguments_digest TEXT NOT NULL,
            arguments_redacted_json TEXT NOT NULL,
            reason TEXT NOT NULL,
            expected_effect TEXT NOT NULL,
            decision TEXT NOT NULL CHECK (decision IN ('PENDING', 'APPROVED', 'DENIED')),
            approver_id TEXT,
            decision_note TEXT,
            consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1)),
            consumed_at TEXT,
            created_at TEXT NOT NULL,
            decided_at TEXT,
            UNIQUE (investigation_id, tool_call_id)
        );

        CREATE TABLE IF NOT EXISTS mantle_incident_memory (
            memory_id TEXT PRIMARY KEY,
            namespace TEXT NOT NULL,
            category TEXT NOT NULL,
            title TEXT NOT NULL,
            content_redacted TEXT NOT NULL,
            tags_json TEXT NOT NULL,
            source_investigation_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_tf_events_investigation_seq
            ON trueforge_turn_events(investigation_id, seq_id ASC);
        CREATE INDEX IF NOT EXISTS idx_tf_approvals_investigation
            ON trueforge_human_approvals(investigation_id, decision);
        CREATE INDEX IF NOT EXISTS idx_incident_memory_ns
            ON mantle_incident_memory(namespace, updated_at DESC);

        INSERT OR REPLACE INTO metadata (key, value)
            VALUES ('persistence_schema_version', '5');
        """,
    ),
    SchemaMigration(
        version=6,
        name="customer_organizations_memberships_and_tenant_isolation",
        sql="""
        CREATE TABLE IF NOT EXISTS customer_organizations (
            organization_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
                status IN ('ACTIVE', 'SUSPENDED')
            ),
            plan_tier TEXT NOT NULL DEFAULT 'enterprise',
            created_by_user_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS customer_memberships (
            membership_id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES customer_organizations(organization_id) ON DELETE CASCADE,
            user_id TEXT NOT NULL,
            email TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('OWNER', 'ADMIN', 'SECURITY_ENGINEER', 'APPROVER', 'AUDITOR', 'VIEWER')
            ),
            status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (
                status IN ('ACTIVE', 'SUSPENDED', 'REMOVED')
            ),
            invited_by_user_id TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            UNIQUE (organization_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS customer_invitations (
            invitation_id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES customer_organizations(organization_id) ON DELETE CASCADE,
            email TEXT NOT NULL,
            role TEXT NOT NULL CHECK (
                role IN ('OWNER', 'ADMIN', 'SECURITY_ENGINEER', 'APPROVER', 'AUDITOR', 'VIEWER')
            ),
            status TEXT NOT NULL CHECK (
                status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED')
            ),
            invited_by_user_id TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_customer_memberships_org_user
            ON customer_memberships(organization_id, user_id, status);
        CREATE INDEX IF NOT EXISTS idx_customer_memberships_user
            ON customer_memberships(user_id, status);
        CREATE INDEX IF NOT EXISTS idx_customer_invitations_org_email
            ON customer_invitations(organization_id, email, status);

        INSERT OR REPLACE INTO metadata (key, value)
            VALUES ('persistence_schema_version', '6');
        """,
    ),
)


def _add_column_if_missing(
    conn: sqlite3.Connection, table_name: str, column_name: str, column_ddl: str
) -> None:
    rows = conn.execute(f"PRAGMA table_info({table_name});").fetchall()
    if not rows:
        return
    existing = {str(r["name"]) for r in rows}
    if column_name not in existing:
        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {column_name} {column_ddl};")


def _ensure_additive_attribution_columns(conn: sqlite3.Connection) -> None:
    """Add nullable user-attribution columns safely if target tables already exist."""
    _add_column_if_missing(conn, "assessment_projects", "created_by_user_id", "TEXT")
    _add_column_if_missing(conn, "assessment_projects", "updated_by_user_id", "TEXT")
    _add_column_if_missing(conn, "test_execution_plans", "created_by_user_id", "TEXT")
    _add_column_if_missing(conn, "test_execution_plans", "created_by_username", "TEXT")
    _add_column_if_missing(conn, "plan_approvals", "approver_user_id", "TEXT")
    _add_column_if_missing(conn, "plan_approvals", "approver_username", "TEXT")


_TENANT_SCOPED_TABLES: tuple[str, ...] = (
    "organization_settings",
    "redteam_runs",
    "attack_executions",
    "evidence_records",
    "regression_tests",
    "target_validation_events",
    "mcp_discoveries",
    "benchmark_runs",
    "assessment_projects",
    "assessment_project_templates",
    "assessment_project_discoveries",
    "research_runs",
    "attack_hypotheses",
    "test_execution_plans",
    "plan_approvals",
    "hypothesis_executions",
    "security_findings",
    "approval_audit_events",
    "research_regressions",
    "user_attributed_audit_events",
    "trueforge_investigations",
    "trueforge_turn_events",
    "trueforge_human_approvals",
    "mantle_incident_memory",
)


def ensure_additive_organization_columns(conn: sqlite3.Connection) -> None:
    """Add ``organization_id`` to every tenant-owned SQLite table without breaking existing local rows."""
    for table_name in _TENANT_SCOPED_TABLES:
        _add_column_if_missing(
            conn,
            table_name,
            "organization_id",
            "TEXT NOT NULL DEFAULT 'default_local_org'",
        )
        rows = conn.execute(f"PRAGMA table_info({table_name});").fetchall()
        if rows:
            conn.execute(
                f"CREATE INDEX IF NOT EXISTS idx_{table_name}_org_id ON {table_name}(organization_id);"
            )


def apply_migrations(conn: sqlite3.Connection) -> int:
    """Apply unapplied additive SQLite migrations idempotently inside a transaction.

    Preserves all existing tables and records and never performs destructive DDL.
    """
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            );
            """
        )
        rows = conn.execute("SELECT version FROM schema_migrations").fetchall()
        applied_versions = {int(row["version"]) for row in rows}
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        latest_version = max(applied_versions, default=0)
        for migration in MIGRATIONS:
            if migration.version in applied_versions:
                continue
            for statement in migration.sql.split(";"):
                stmt = statement.strip()
                if stmt:
                    conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                (migration.version, migration.name, now_iso),
            )
            latest_version = max(latest_version, migration.version)
        _ensure_additive_attribution_columns(conn)
        ensure_additive_organization_columns(conn)
        # bridge_token_expiry was baked into the v5 CREATE TABLE, so an existing DB that
        # already recorded v5 would be missing the column; add it additively and idempotently.
        _add_column_if_missing(conn, "trueforge_investigations", "bridge_token_expiry", "TEXT")
        conn.commit()
        return latest_version
    except Exception:
        conn.rollback()
        raise
