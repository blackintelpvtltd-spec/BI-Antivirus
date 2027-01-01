"""
BI Antivirus - Dual SQLite / PostgreSQL Compatibility Adapter & Safe Migration Utilities.

Supports:
- Local/dev SQLite (`sqlite3`) when `BI_DATABASE_URL` / `DATABASE_URL` is unset.
- Production persistent PostgreSQL (`psycopg` v3) when `BI_DATABASE_URL` or `DATABASE_URL` is set.
- Authoritative 14-table migration manifest, non-destructive JSON backup, idempotent SQLite -> PostgreSQL
  migration with active-only OTP/session filtering, sequence synchronization, and relational verification.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

_INSERT_OR_REPLACE_RE = re.compile(
    r"INSERT\s+OR\s+REPLACE\s+INTO\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]+)\)\s*VALUES\s*\(([^)]+)\)",
    re.IGNORECASE | re.DOTALL,
)
_PRAGMA_TABLE_INFO_RE = re.compile(r"PRAGMA\s+table_info\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)", re.IGNORECASE)

_TABLE_PK_MAP: Dict[str, str] = {
    "schema_meta": "version",
    "rate_limits": "bucket_key",
    "subscriptions": "user_id",
    "admin_plan_configs": "plan_id",
    "sessions": "session_hash",
    "webhook_events": "event_id",
}


@dataclass(frozen=True)
class TableMigrationSpec:
    name: str
    pk_columns: Tuple[str, ...]
    has_serial_id: bool = False
    fk_user_col: Optional[str] = None
    active_filter_sql: Optional[str] = None


# Single authoritative manifest of all 14 AccountDatabase tables in dependency order.
MIGRATION_MANIFEST: Tuple[TableMigrationSpec, ...] = (
    TableMigrationSpec("schema_meta", ("version",)),
    TableMigrationSpec("users", ("id",), has_serial_id=True),
    TableMigrationSpec(
        "email_otps",
        ("id",),
        has_serial_id=True,
        active_filter_sql="consumed = 0 AND expires_at > ?",
    ),
    TableMigrationSpec(
        "sessions",
        ("session_hash",),
        fk_user_col="user_id",
        active_filter_sql="revoked = 0 AND expires_at > ?",
    ),
    TableMigrationSpec("subscriptions", ("user_id",), fk_user_col="user_id"),
    TableMigrationSpec("account_audit_log", ("id",), has_serial_id=True),
    TableMigrationSpec("rate_limits", ("bucket_key",)),
    TableMigrationSpec("payments", ("id",), has_serial_id=True, fk_user_col="user_id"),
    TableMigrationSpec("webhook_events", ("event_id",)),
    TableMigrationSpec("subscription_events", ("id",), has_serial_id=True, fk_user_col="user_id"),
    TableMigrationSpec("admin_plan_configs", ("plan_id",)),
    TableMigrationSpec("daily_feature_usage", ("user_id", "usage_date_utc"), fk_user_col="user_id"),
    TableMigrationSpec("email_delivery_logs", ("id",), has_serial_id=True),
    TableMigrationSpec("central_security_logs", ("id",), has_serial_id=True),
    TableMigrationSpec("support_tickets", ("id",), has_serial_id=True, fk_user_col="user_id"),
    TableMigrationSpec("support_ticket_replies", ("id",), has_serial_id=True),
    TableMigrationSpec("support_ticket_notes", ("id",), has_serial_id=True),
    TableMigrationSpec("support_ticket_status_history", ("id",), has_serial_id=True),
)


def translate_sql_for_postgres(sql: str) -> Tuple[str, bool]:
    """Translate SQLite idioms in account/subscription queries into PostgreSQL-compatible SQL.

    Returns (translated_sql, needs_returning_id).
    """
    s = sql.strip()
    if s.upper() == "BEGIN IMMEDIATE":
        return "BEGIN", False

    pragma_m = _PRAGMA_TABLE_INFO_RE.match(s)
    if pragma_m:
        tbl = pragma_m.group(1)
        return f"SELECT column_name AS name FROM information_schema.columns WHERE table_name = '{tbl}'", False

    s = re.sub(r"INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT", "SERIAL PRIMARY KEY", s, flags=re.IGNORECASE)

    def _replace_upsert(m: re.Match) -> str:
        tbl = m.group(1)
        cols = [c.strip() for c in m.group(2).split(",")]
        vals = m.group(3)
        pk = _TABLE_PK_MAP.get(tbl.lower(), cols[0])
        non_pk = [c for c in cols if c != pk]
        if non_pk:
            updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in non_pk)
            conflict_action = f"DO UPDATE SET {updates}"
        else:
            conflict_action = "DO NOTHING"
        return f"INSERT INTO {tbl}({', '.join(cols)}) VALUES ({vals}) ON CONFLICT ({pk}) {conflict_action}"

    s = _INSERT_OR_REPLACE_RE.sub(_replace_upsert, s)
    s = s.replace("?", "%s")

    needs_returning = False
    upper_s = s.upper()
    if (
        re.match(
            r"^\s*INSERT\s+INTO\s+(users|email_otps|email_delivery_logs|central_security_logs|payments|support_tickets|support_ticket_replies|support_ticket_notes|support_ticket_status_history)\b",
            s,
            re.IGNORECASE,
        )
        and "RETURNING" not in upper_s
        and "ON CONFLICT" not in upper_s
    ):
        s = s.rstrip(";") + " RETURNING id"
        needs_returning = True

    return s, needs_returning


class PostgresCompatCursor:
    """Wraps a psycopg cursor so `.lastrowid`, `.fetchone()`, `.fetchall()` match sqlite3."""

    def __init__(self, inner_cur: Any, lastrowid: Optional[int] = None):
        self._cur = inner_cur
        self.lastrowid = lastrowid

    def fetchone(self):
        return self._cur.fetchone()

    def fetchall(self):
        return self._cur.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount


class PostgresCompatConnection:
    """Wraps a psycopg v3 connection to provide sqlite3-compatible `.execute()` and `.executescript()`."""

    def __init__(self, raw_conn: Any):
        self._conn = raw_conn

    def execute(self, sql: str, params: Iterable[Any] = ()) -> PostgresCompatCursor:
        pg_sql, needs_returning = translate_sql_for_postgres(sql)
        cur = self._conn.cursor()
        cur.execute(pg_sql, tuple(params) if params else ())
        lastrowid = None
        if needs_returning:
            row = cur.fetchone()
            if row is not None:
                lastrowid = row["id"] if isinstance(row, dict) else row[0]
        return PostgresCompatCursor(cur, lastrowid=lastrowid)

    def executescript(self, script: str) -> None:
        for stmt in script.split(";"):
            clean = stmt.strip()
            if clean:
                self.execute(clean)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def open_postgres_connection(database_url: str) -> PostgresCompatConnection:
    """Open a PostgreSQL connection using psycopg v3 with dict_row."""
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL URL configured but 'psycopg' is not installed. Run: pip install psycopg[binary]"
        ) from exc
    conn = psycopg.connect(database_url, row_factory=dict_row)
    return PostgresCompatConnection(conn)


def _open_sqlite_readonly(sqlite_path: Path) -> sqlite3.Connection:
    resolved = Path(sqlite_path).resolve()
    try:
        conn = sqlite3.connect(f"file:{resolved.as_posix()}?mode=ro", uri=True)
    except sqlite3.OperationalError:
        conn = sqlite3.connect(str(resolved))
    conn.row_factory = sqlite3.Row
    return conn


def inspect_sqlite_manifest_counts(sqlite_path: Path, now_ts: Optional[float] = None) -> Dict[str, Dict[str, int]]:
    """Return exact source_total, eligible, and excluded_expired counts for every manifest table."""
    now = time.time() if now_ts is None else float(now_ts)
    conn = _open_sqlite_readonly(sqlite_path)
    try:
        existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        report: Dict[str, Dict[str, int]] = {}
        for spec in MIGRATION_MANIFEST:
            if spec.name not in existing:
                report[spec.name] = {"source_total": 0, "eligible": 0, "excluded_expired": 0, "present": 0}
                continue
            total = int(conn.execute(f"SELECT COUNT(*) FROM {spec.name}").fetchone()[0])
            if spec.active_filter_sql:
                eligible = int(conn.execute(f"SELECT COUNT(*) FROM {spec.name} WHERE {spec.active_filter_sql}", (now,)).fetchone()[0])
            else:
                eligible = total
            report[spec.name] = {
                "source_total": total,
                "eligible": eligible,
                "excluded_expired": max(0, total - eligible),
                "present": 1,
            }
        return report
    finally:
        conn.close()


def export_sqlite_to_json_backup(sqlite_path: Path, backup_path: Path) -> Path:
    """Create a non-destructive JSON backup of all manifest tables."""
    sqlite_path = Path(sqlite_path)
    backup_path = Path(backup_path)
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    dump: Dict[str, Any] = {"exported_at": time.time(), "source": str(sqlite_path), "tables": {}}
    conn = _open_sqlite_readonly(sqlite_path)
    try:
        existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for spec in MIGRATION_MANIFEST:
            if spec.name in existing:
                rows = conn.execute(f"SELECT * FROM {spec.name}").fetchall()
                dump["tables"][spec.name] = [dict(r) for r in rows]
    finally:
        conn.close()
    backup_path.write_text(json.dumps(dump, indent=2), encoding="utf-8")
    return backup_path


def _sync_postgres_sequence(pg_conn: PostgresCompatConnection, table_name: str) -> None:
    """Reset PostgreSQL SERIAL sequence to MAX(id) after explicit ID imports."""
    sql = (
        f"SELECT setval(pg_get_serial_sequence('{table_name}', 'id'), "
        f"COALESCE((SELECT MAX(id) FROM {table_name}), 1), "
        f"(SELECT MAX(id) IS NOT NULL FROM {table_name}))"
    )
    pg_conn.execute(sql)


def migrate_sqlite_to_postgres(
    sqlite_path: Path,
    database_url: str,
    now_ts: Optional[float] = None,
    pg_conn_override: Optional[PostgresCompatConnection] = None,
) -> Dict[str, int]:
    """Idempotently migrate all manifest tables from SQLite into PostgreSQL in a single transaction.

    - Preserves primary keys, explicit IDs, timestamps, and account ownership.
    - Preserves only non-expired/non-consumed OTPs and non-expired/non-revoked sessions.
    - Synchronizes PostgreSQL SERIAL sequences after explicit ID imports.
    - Rolls back all writes on any error; never modifies or deletes the SQLite source.
    """
    now = time.time() if now_ts is None else float(now_ts)
    sqlite_conn = _open_sqlite_readonly(sqlite_path)
    pg_conn = pg_conn_override if pg_conn_override is not None else open_postgres_connection(database_url)
    counts: Dict[str, int] = {}
    try:
        existing = {r[0] for r in sqlite_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for spec in MIGRATION_MANIFEST:
            if spec.name not in existing:
                counts[spec.name] = 0
                continue
            if spec.active_filter_sql:
                rows = [dict(r) for r in sqlite_conn.execute(f"SELECT * FROM {spec.name} WHERE {spec.active_filter_sql}", (now,)).fetchall()]
            else:
                rows = [dict(r) for r in sqlite_conn.execute(f"SELECT * FROM {spec.name}").fetchall()]
            migrated = 0
            conflict_cols = ", ".join(spec.pk_columns)
            for r in rows:
                cols = list(r.keys())
                placeholders = ", ".join(["?"] * len(cols))
                sql = (
                    f"INSERT INTO {spec.name}({', '.join(cols)}) VALUES ({placeholders}) "
                    f"ON CONFLICT ({conflict_cols}) DO NOTHING"
                )
                pg_conn.execute(sql, [r[c] for c in cols])
                migrated += 1
            if spec.has_serial_id and migrated > 0:
                _sync_postgres_sequence(pg_conn, spec.name)
            counts[spec.name] = migrated
        pg_conn.commit()
    except Exception:
        pg_conn.rollback()
        raise
    finally:
        sqlite_conn.close()
        if pg_conn_override is None:
            pg_conn.close()
    return counts


def verify_migration_integrity(
    sqlite_path: Path,
    database_url: str,
    now_ts: Optional[float] = None,
    pg_conn_override: Optional[PostgresCompatConnection] = None,
) -> Dict[str, Any]:
    """Verify per-table row counts, schema_meta version, and user_id foreign-key relationships."""
    src_report = inspect_sqlite_manifest_counts(sqlite_path, now_ts=now_ts)
    pg_conn = pg_conn_override if pg_conn_override is not None else open_postgres_connection(database_url)
    try:
        table_results: Dict[str, Dict[str, Any]] = {}
        orphan_checks: Dict[str, int] = {}
        all_counts_ok = True

        for spec in MIGRATION_MANIFEST:
            row = pg_conn.execute(f"SELECT COUNT(*) AS cnt FROM {spec.name}").fetchone()
            dest_cnt = int(row["cnt"] if isinstance(row, dict) else row[0])
            eligible = src_report[spec.name]["eligible"]
            ok = dest_cnt >= eligible
            if not ok:
                all_counts_ok = False
            table_results[spec.name] = {
                "source_total": src_report[spec.name]["source_total"],
                "eligible": eligible,
                "excluded_expired": src_report[spec.name]["excluded_expired"],
                "destination": dest_cnt,
                "ok": ok,
            }

        for spec in MIGRATION_MANIFEST:
            if spec.fk_user_col:
                orow = pg_conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM {spec.name} t "
                    f"WHERE NOT EXISTS (SELECT 1 FROM users u WHERE u.id = t.{spec.fk_user_col})"
                ).fetchone()
                orphan_checks[spec.name] = int(orow["cnt"] if isinstance(orow, dict) else orow[0])

        orphans_ok = all(v == 0 for v in orphan_checks.values())
        return {
            "verified": bool(all_counts_ok and orphans_ok),
            "counts_ok": all_counts_ok,
            "orphans_ok": orphans_ok,
            "tables": table_results,
            "orphan_checks": orphan_checks,
        }
    finally:
        if pg_conn_override is None:
            pg_conn.close()
