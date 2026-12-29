"""
BI Antivirus - Safe Neon PostgreSQL Backup, Dry-Run, Migration & Verification Tool.

Never prints or logs DATABASE_URL, passwords, or secrets.
Usage:
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --dry-run
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --backup backups/accounts_backup.json
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --migrate
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Dict

from bi_antivirus.backend.account_service import AccountDatabase
from bi_antivirus.backend.db_adapter import (
    export_sqlite_to_json_backup,
    migrate_sqlite_to_postgres,
    open_postgres_connection,
)

TABLES = (
    "users",
    "subscriptions",
    "payments",
    "webhook_events",
    "subscription_events",
    "admin_plan_configs",
    "daily_feature_usage",
    "account_audit_log",
    "email_delivery_logs",
    "central_security_logs",
)


def inspect_sqlite_counts(sqlite_path: Path) -> Dict[str, int]:
    conn = sqlite3.connect(str(sqlite_path))
    try:
        existing = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        return {
            t: (int(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]) if t in existing else 0)
            for t in TABLES
        }
    finally:
        conn.close()


def inspect_postgres_counts(database_url: str) -> Dict[str, int]:
    conn = open_postgres_connection(database_url)
    try:
        counts: Dict[str, int] = {}
        for t in TABLES:
            row = conn.execute(f"SELECT COUNT(*) AS cnt FROM {t}").fetchone()
            counts[t] = int(row["cnt"] if isinstance(row, dict) else row[0])
        return counts
    finally:
        conn.close()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="BI Antivirus Neon PostgreSQL migration & verification tool")
    parser.add_argument("--sqlite", required=True, help="Path to source SQLite accounts.db")
    parser.add_argument("--backup", default="", help="Optional JSON backup output path")
    parser.add_argument("--dry-run", action="store_true", help="Inspect counts without writing to Postgres")
    parser.add_argument("--migrate", action="store_true", help="Initialize Neon schema and migrate records")
    parser.add_argument("--verify", action="store_true", help="Compare SQLite vs Neon PostgreSQL row counts")
    args = parser.parse_args(argv)

    sqlite_path = Path(args.sqlite)
    if not sqlite_path.exists():
        print(json.dumps({"error": f"SQLite file not found: {sqlite_path}"}))
        return 1

    src_counts = inspect_sqlite_counts(sqlite_path)
    if args.backup:
        out = export_sqlite_to_json_backup(sqlite_path, Path(args.backup))
        print(json.dumps({"backup_created": str(out), "source_counts": src_counts}))

    if args.dry_run:
        print(json.dumps({"mode": "dry_run", "source_counts": src_counts}))
        return 0

    db_url = (os.environ.get("BI_DATABASE_URL") or os.environ.get("DATABASE_URL") or "").strip()
    if not db_url.startswith(("postgres://", "postgresql://")):
        print(json.dumps({"error": "DATABASE_URL / BI_DATABASE_URL is not set to a PostgreSQL URI."}))
        return 2

    if args.migrate:
        AccountDatabase(db_path=sqlite_path, database_url=db_url)
        migrated = migrate_sqlite_to_postgres(sqlite_path, db_url)
        pg_counts = inspect_postgres_counts(db_url)
        print(json.dumps({"mode": "migrated", "migrated": migrated, "postgres_counts": pg_counts}))
        return 0

    if args.verify:
        pg_counts = inspect_postgres_counts(db_url)
        match = all(pg_counts.get(k, 0) >= v for k, v in src_counts.items())
        print(json.dumps({"mode": "verify", "source_counts": src_counts, "postgres_counts": pg_counts, "verified": match}))
        return 0 if match else 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
