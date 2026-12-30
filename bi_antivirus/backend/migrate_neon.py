"""
BI Antivirus - Safe Neon PostgreSQL Backup, Dry-Run, Migration & Verification Tool.

Never prints or logs DATABASE_URL, passwords, or secrets.
Usage:
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --dry-run
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --backup backups/accounts_backup.json
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --migrate
  py -m bi_antivirus.backend.migrate_neon --sqlite data/central_backend/accounts.db --verify
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Dict

from bi_antivirus.backend.account_service import AccountDatabase
from bi_antivirus.backend.db_adapter import (
    MIGRATION_MANIFEST,
    export_sqlite_to_json_backup,
    inspect_sqlite_manifest_counts,
    migrate_sqlite_to_postgres,
    open_postgres_connection,
    verify_migration_integrity,
)

TABLES = tuple(spec.name for spec in MIGRATION_MANIFEST)


def inspect_sqlite_counts(sqlite_path: Path) -> Dict[str, int]:
    report = inspect_sqlite_manifest_counts(sqlite_path)
    return {t: report[t]["source_total"] for t in TABLES}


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
    parser.add_argument("--verify", action="store_true", help="Compare SQLite vs Neon PostgreSQL counts and relationships")
    args = parser.parse_args(argv)

    sqlite_path = Path(args.sqlite)
    if not sqlite_path.exists():
        print(json.dumps({"error": f"SQLite file not found: {sqlite_path}"}))
        return 1

    manifest_report = inspect_sqlite_manifest_counts(sqlite_path)
    src_counts = {t: manifest_report[t]["source_total"] for t in TABLES}
    if args.backup:
        out = export_sqlite_to_json_backup(sqlite_path, Path(args.backup))
        print(json.dumps({"backup_created": str(out), "source_counts": src_counts}))

    if args.dry_run:
        print(
            json.dumps(
                {
                    "mode": "dry_run",
                    "manifest_tables": list(TABLES),
                    "source_counts": src_counts,
                    "details": manifest_report,
                }
            )
        )
        return 0

    db_url = (os.environ.get("BI_DATABASE_URL") or os.environ.get("DATABASE_URL") or "").strip()
    if not db_url.startswith(("postgres://", "postgresql://")):
        print(json.dumps({"error": "DATABASE_URL / BI_DATABASE_URL is not set to a PostgreSQL URI."}))
        return 2

    if args.migrate:
        AccountDatabase(db_path=sqlite_path, database_url=db_url)
        migrated = migrate_sqlite_to_postgres(sqlite_path, db_url)
        integrity = verify_migration_integrity(sqlite_path, db_url)
        print(json.dumps({"mode": "migrated", "migrated": migrated, "integrity": integrity}))
        return 0 if integrity["verified"] else 3

    if args.verify:
        integrity = verify_migration_integrity(sqlite_path, db_url)
        print(json.dumps({"mode": "verify", **integrity}))
        return 0 if integrity["verified"] else 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
