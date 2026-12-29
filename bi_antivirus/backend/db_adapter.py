"""
BI Antivirus - Dual SQLite / PostgreSQL Compatibility Adapter & Safe Migration Utilities.

Supports:
- Local/dev SQLite (`sqlite3`) when `BI_DATABASE_URL` / `DATABASE_URL` is unset.
- Production persistent PostgreSQL (`psycopg` v3) when `BI_DATABASE_URL` or `DATABASE_URL` is set.
- Non-destructive JSON backup & idempotent SQLite -> PostgreSQL migration preserving all users,
  subscriptions, payments, webhook events, daily usage, and audit logs.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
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
}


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
    if re.match(r"^\s*INSERT\s+INTO\s+(users|email_otps|email_delivery_logs|central_security_logs)\b", s, re.IGNORECASE) and "RETURNING" not in s.upper():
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


def export_sqlite_to_json_backup(sqlite_path: Path, backup_path: Path) -> Path:
    """Create a non-destructive JSON backup of all account, subscription, payment, and audit tables."""
    tables = [
        "schema_meta",
        "users",
        "email_otps",
        "sessions",
        "subscriptions",
        "payments",
        "webhook_events",
        "subscription_events",
        "admin_plan_configs",
        "daily_feature_usage",
        "email_delivery_logs",
        "central_security_logs",
        "account_audit_log",
        "rate_limits",
    ]
    sqlite_path = Path(sqlite_path)
    backup_path = Path(backup_path)
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    dump: Dict[str, Any] = {"exported_at": time.time(), "source": str(sqlite_path), "tables": {}}
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    try:
        existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for tbl in tables:
            if tbl in existing:
                rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
                dump["tables"][tbl] = [dict(r) for r in rows]
    finally:
        conn.close()
    backup_path.write_text(json.dumps(dump, indent=2), encoding="utf-8")
    return backup_path


def migrate_sqlite_to_postgres(sqlite_path: Path, database_url: str) -> Dict[str, int]:
    """Idempotently migrate existing SQLite records into PostgreSQL without deleting source data."""
    sqlite_conn = sqlite3.connect(str(sqlite_path))
    sqlite_conn.row_factory = sqlite3.Row
    pg_conn = open_postgres_connection(database_url)
    counts: Dict[str, int] = {}
    try:
        existing = {r[0] for r in sqlite_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        for tbl in ("users", "subscriptions", "payments", "webhook_events", "subscription_events", "admin_plan_configs", "daily_feature_usage", "email_delivery_logs", "central_security_logs", "account_audit_log"):
            if tbl not in existing:
                counts[tbl] = 0
                continue
            rows = [dict(r) for r in sqlite_conn.execute(f"SELECT * FROM {tbl}").fetchall()]
            migrated = 0
            for r in rows:
                cols = list(r.keys())
                placeholders = ", ".join(["?"] * len(cols))
                sql = f"INSERT INTO {tbl}({', '.join(cols)}) VALUES ({placeholders}) ON CONFLICT DO NOTHING"
                pg_conn.execute(sql, [r[c] for c in cols])
                migrated += 1
            counts[tbl] = migrated
        pg_conn.commit()
    except Exception:
        pg_conn.rollback()
        raise
    finally:
        sqlite_conn.close()
        pg_conn.close()
    return counts
