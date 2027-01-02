"""
BI Antivirus - Centralized Update Backend Database, Orchestrator, and HTTPS/TLS Server.
Provides:
- Encrypted-at-rest release package storage and tamper-evident hash-chained admin audit logs
- Weekly & Emergency signed update publishing (Ed25519)
- Staged rollouts (CANARY -> PILOT -> GA) with automatic halt on failure threshold
- Rollback & failure reporting
- Connected PC monitoring
- Offline Government network signed package export (.biu / .json)
- Strict TLS 1.2+ HTTPS server with Admin 2FA session gating
"""

import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import ssl
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from bi_antivirus.backend.account_service import AccountDatabase, AccountService
from bi_antivirus.backend.sms_otp_adapter import get_sms_provider_catalog
from bi_antivirus.backend.subscription_payment_service import SubscriptionPaymentService
from bi_antivirus.backend.security import (
    AdminAuth2FAManager,
    Ed25519PackageSigner,
    EncryptedAtRestStore,
    redact_sensitive_data,
)
from bi_antivirus.config import DATA_DIR

logger = logging.getLogger("bi_antivirus.backend.update_server")

VALID_STAGES = ("CANARY", "PILOT", "GA", "HALTED", "ROLLED_BACK")
VALID_CHANNELS = ("WEEKLY", "EMERGENCY")


class CentralUpdateDatabase:
    """SQLite database for centralized updates, endpoints, failure reports, and hash-chained admin audit logs."""

    def __init__(self, db_path: Path, store: EncryptedAtRestStore):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.store = store
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS releases (
                    release_id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    sequence INTEGER UNIQUE NOT NULL,
                    channel TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    canary_percent INTEGER NOT NULL DEFAULT 100,
                    emergency INTEGER NOT NULL DEFAULT 0,
                    halted INTEGER NOT NULL DEFAULT 0,
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    success_count INTEGER NOT NULL DEFAULT 0,
                    failure_threshold INTEGER NOT NULL DEFAULT 2,
                    package_enc TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    notes TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS endpoints (
                    endpoint_id TEXT PRIMARY KEY,
                    hostname TEXT NOT NULL,
                    os_version TEXT DEFAULT '',
                    ring TEXT NOT NULL DEFAULT 'GA',
                    current_version TEXT DEFAULT '',
                    current_sequence INTEGER NOT NULL DEFAULT 0,
                    update_status TEXT NOT NULL DEFAULT 'UNKNOWN',
                    last_error TEXT DEFAULT '',
                    last_checkin REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS failure_reports (
                    report_id TEXT PRIMARY KEY,
                    endpoint_id TEXT NOT NULL,
                    version TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    reported_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    username TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    details TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                );
                """
            )

    def append_audit(self, username: str, role: str, action: str, target: str, details: str) -> str:
        """Append a tamper-evident hash-chained admin audit entry."""
        clean_details = redact_sensitive_data(details)
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT entry_hash FROM admin_audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev_hash = row["entry_hash"] if row else ("0" * 64)
            canonical = f"{now:.6f}|{username}|{role}|{action}|{target}|{clean_details}|{prev_hash}"
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            conn.execute(
                """
                INSERT INTO admin_audit_log (timestamp, username, role, action, target, details, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now, username, role, action, target, clean_details, prev_hash, entry_hash),
            )
            return entry_hash

    def verify_audit_chain(self) -> Tuple[bool, int]:
        """Verify cryptographic hash chain across all admin audit log entries."""
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM admin_audit_log ORDER BY id ASC").fetchall()
        expected_prev = "0" * 64
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, row["id"]
            canonical = (
                f"{row['timestamp']:.6f}|{row['username']}|{row['role']}|"
                f"{row['action']}|{row['target']}|{row['details']}|{row['prev_hash']}"
            )
            calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(calc, row["entry_hash"]):
                return False, row["id"]
            expected_prev = row["entry_hash"]
        return True, len(rows)

    def list_audit_entries(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM admin_audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def get_next_sequence(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT MAX(sequence) AS max_seq FROM releases").fetchone()
            return int(row["max_seq"] or 1) + 1

    def save_release(
        self,
        release_id: str,
        package: Dict[str, Any],
        channel: str,
        stage: str,
        canary_percent: int,
        emergency: bool,
        failure_threshold: int,
        created_by: str,
        notes: str = "",
    ) -> None:
        manifest = package["manifest"]
        enc_pkg = self.store.encrypt_json(package, aad=f"release:{release_id}".encode("utf-8"))
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO releases (
                    release_id, version, sequence, channel, stage, canary_percent,
                    emergency, halted, failure_count, success_count, failure_threshold,
                    package_enc, created_by, created_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, ?)
                """,
                (
                    release_id,
                    manifest["version"],
                    int(manifest["sequence"]),
                    channel.upper(),
                    stage.upper(),
                    int(canary_percent),
                    1 if emergency else 0,
                    int(failure_threshold),
                    enc_pkg,
                    created_by,
                    time.time(),
                    notes,
                ),
            )

    def get_release_package(self, release_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM releases WHERE release_id = ?", (release_id,)).fetchone()
        if not row:
            return None
        return self.store.decrypt_json(row["package_enc"], aad=f"release:{release_id}".encode("utf-8"))

    def list_releases(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT release_id, version, sequence, channel, stage, canary_percent,
                       emergency, halted, failure_count, success_count, failure_threshold,
                       created_by, created_at, notes
                FROM releases ORDER BY sequence DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def update_release_stage(self, release_id: str, stage: str, canary_percent: Optional[int] = None, halted: Optional[bool] = None) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT release_id FROM releases WHERE release_id = ?", (release_id,)).fetchone()
            if not row:
                return False
            if canary_percent is not None and halted is not None:
                conn.execute(
                    "UPDATE releases SET stage = ?, canary_percent = ?, halted = ? WHERE release_id = ?",
                    (stage.upper(), int(canary_percent), 1 if halted else 0, release_id),
                )
            elif halted is not None:
                conn.execute(
                    "UPDATE releases SET stage = ?, halted = ? WHERE release_id = ?",
                    (stage.upper(), 1 if halted else 0, release_id),
                )
            else:
                conn.execute("UPDATE releases SET stage = ? WHERE release_id = ?", (stage.upper(), release_id))
            return True

    def upsert_endpoint(
        self,
        endpoint_id: str,
        hostname: str,
        os_version: str = "",
        ring: str = "GA",
        current_version: str = "",
        current_sequence: int = 0,
        update_status: str = "UP_TO_DATE",
        last_error: str = "",
    ) -> None:
        now = time.time()
        clean_err = redact_sensitive_data(last_error)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO endpoints (
                    endpoint_id, hostname, os_version, ring, current_version,
                    current_sequence, update_status, last_error, last_checkin
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id) DO UPDATE SET
                    hostname = excluded.hostname,
                    os_version = CASE WHEN excluded.os_version != '' THEN excluded.os_version ELSE endpoints.os_version END,
                    ring = excluded.ring,
                    current_version = CASE WHEN excluded.current_version != '' THEN excluded.current_version ELSE endpoints.current_version END,
                    current_sequence = CASE WHEN excluded.current_sequence > 0 THEN excluded.current_sequence ELSE endpoints.current_sequence END,
                    update_status = excluded.update_status,
                    last_error = excluded.last_error,
                    last_checkin = excluded.last_checkin
                """,
                (endpoint_id, hostname, os_version, ring.upper(), current_version, int(current_sequence), update_status, clean_err, now),
            )

    def list_endpoints(self) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM endpoints ORDER BY last_checkin DESC").fetchall()
        return [dict(r) for r in rows]

    def record_failure_and_maybe_halt(
        self,
        endpoint_id: str,
        version: str,
        sequence: int,
        reason: str,
        rolled_back: bool,
    ) -> Tuple[bool, str]:
        report_id = f"FAIL-{uuid.uuid4().hex[:10].upper()}"
        clean_reason = redact_sensitive_data(reason)
        halted_now = False
        release_id = ""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO failure_reports (report_id, endpoint_id, version, sequence, reason, rolled_back, reported_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (report_id, endpoint_id, version, int(sequence), clean_reason, 1 if rolled_back else 0, time.time()),
            )
            rel = conn.execute(
                "SELECT release_id, failure_count, failure_threshold FROM releases WHERE sequence = ?",
                (int(sequence),),
            ).fetchone()
            if rel:
                release_id = rel["release_id"]
                new_failures = int(rel["failure_count"]) + 1
                threshold = int(rel["failure_threshold"])
                if new_failures >= threshold:
                    halted_now = True
                    conn.execute(
                        "UPDATE releases SET failure_count = ?, halted = 1, stage = 'HALTED' WHERE release_id = ?",
                        (new_failures, release_id),
                    )
                else:
                    conn.execute(
                        "UPDATE releases SET failure_count = ? WHERE release_id = ?",
                        (new_failures, release_id),
                    )
        return halted_now, release_id

    def increment_release_success(self, sequence: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE releases SET success_count = success_count + 1 WHERE sequence = ?",
                (int(sequence),),
            )

    def list_failure_reports(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM failure_reports ORDER BY reported_at DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


class CentralUpdateBackend:
    """Orchestrates weekly/emergency signed updates, staged rollouts, 2FA admin actions, and endpoint monitoring."""

    def __init__(self, backend_dir: Optional[Path] = None):
        env_dir = os.environ.get("BI_BACKEND_DIR", "").strip()
        resolved_dir = Path(backend_dir) if backend_dir else (Path(env_dir) if env_dir else (DATA_DIR / "central_backend"))
        self.backend_dir = resolved_dir
        self.backend_dir.mkdir(parents=True, exist_ok=True)
        self.store = EncryptedAtRestStore(key_path=self.backend_dir / "backend_master.key")
        self.signer = Ed25519PackageSigner(store=self.store, key_file=self.backend_dir / "signing_key.enc.json")
        self.auth = AdminAuth2FAManager(store=self.store, auth_state_path=self.backend_dir / "admins.enc.json")
        self.db = CentralUpdateDatabase(db_path=self.backend_dir / "central_updates.db", store=self.store)
        self.accounts = AccountService(db=AccountDatabase(db_path=self.backend_dir / "accounts.db"))
        self.subscriptions = SubscriptionPaymentService(self.accounts)

    def get_public_keys_pem(self) -> List[str]:
        return self.signer.get_trusted_public_keys_pem()

    def _require_admin(self, session_token: str, roles: Optional[List[str]] = None) -> Dict[str, Any]:
        ok, sess, msg = self.auth.validate_2fa_session(session_token, required_roles=roles)
        if not ok or not sess:
            raise PermissionError(msg)
        return sess

    def publish_update(
        self,
        session_token: str,
        version: str,
        signatures: List[Dict[str, Any]],
        cve_advisories: Optional[List[Dict[str, Any]]] = None,
        domain_reputations: Optional[List[str]] = None,
        channel: str = "WEEKLY",
        stage: str = "CANARY",
        canary_percent: int = 25,
        emergency: bool = False,
        failure_threshold: int = 2,
        notes: str = "",
    ) -> Dict[str, Any]:
        """Publish a signed update package (requires 2FA-verified SUPER_ADMIN or SEC_OPS session)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        ch = channel.upper()
        st = stage.upper()
        if ch not in VALID_CHANNELS:
            raise ValueError(f"Invalid channel: {channel}")
        if st not in ("CANARY", "PILOT", "GA"):
            raise ValueError(f"Initial stage must be CANARY, PILOT, or GA (got {stage})")

        sequence = self.db.get_next_sequence()
        package = self.signer.sign_package(
            version=version,
            sequence=sequence,
            signatures=signatures,
            cve_advisories=cve_advisories,
            domain_reputations=domain_reputations,
            channel=ch,
            stage=st,
            emergency=emergency,
        )
        release_id = f"REL-{sequence:05d}-{uuid.uuid4().hex[:6].upper()}"
        self.db.save_release(
            release_id=release_id,
            package=package,
            channel=ch,
            stage=st,
            canary_percent=canary_percent,
            emergency=emergency,
            failure_threshold=failure_threshold,
            created_by=sess["username"],
            notes=notes,
        )
        self.db.append_audit(
            username=sess["username"],
            role=sess["role"],
            action="PUBLISH_EMERGENCY_UPDATE" if emergency else "PUBLISH_UPDATE",
            target=release_id,
            details=f"version={version} sequence={sequence} channel={ch} stage={st}",
        )
        return {
            "release_id": release_id,
            "version": version,
            "sequence": sequence,
            "channel": ch,
            "stage": st,
            "emergency": emergency,
            "public_key_pem": self.signer.get_public_key_pem(),
        }

    def trigger_emergency_update(
        self,
        session_token: str,
        version: str,
        signatures: List[Dict[str, Any]],
        cve_advisories: Optional[List[Dict[str, Any]]] = None,
        domain_reputations: Optional[List[str]] = None,
        notes: str = "Emergency zero-day signature push",
    ) -> Dict[str, Any]:
        """Immediately publish an emergency security update bypassing the weekly cadence."""
        return self.publish_update(
            session_token=session_token,
            version=version,
            signatures=signatures,
            cve_advisories=cve_advisories,
            domain_reputations=domain_reputations,
            channel="EMERGENCY",
            stage="GA",
            canary_percent=100,
            emergency=True,
            failure_threshold=2,
            notes=notes,
        )

    def advance_stage(self, session_token: str, release_id: str, new_stage: str, canary_percent: int = 100) -> bool:
        """Promote a staged release (e.g., CANARY -> PILOT -> GA)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        st = new_stage.upper()
        if st not in ("CANARY", "PILOT", "GA"):
            raise ValueError(f"Cannot advance to stage {new_stage}")
        ok = self.db.update_release_stage(release_id, st, canary_percent=canary_percent, halted=False)
        if ok:
            self.db.append_audit(sess["username"], sess["role"], "ADVANCE_STAGE", release_id, f"stage={st} canary_percent={canary_percent}")
        return ok

    def rollback_release(self, session_token: str, release_id: str, reason: str = "Admin rollback") -> bool:
        """Halt and mark a release as ROLLED_BACK so no further endpoints install it."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS"])
        ok = self.db.update_release_stage(release_id, "ROLLED_BACK", halted=True)
        if ok:
            self.db.append_audit(sess["username"], sess["role"], "ROLLBACK_RELEASE", release_id, reason)
        return ok

    def export_offline_package(self, session_token: str, release_id: str) -> Optional[Dict[str, Any]]:
        """Export a signed update package for air-gapped / restricted Government networks (no private keys)."""
        sess = self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS", "AUDITOR"])
        pkg = self.db.get_release_package(release_id)
        if not pkg:
            return None
        self.db.append_audit(sess["username"], sess["role"], "EXPORT_OFFLINE_PACKAGE", release_id, f"version={pkg['manifest']['version']}")
        return pkg

    def get_fleet_update_status(self, session_token: str) -> Dict[str, Any]:
        """Return centralized PC update statuses, release history, and failure reports."""
        self._require_admin(session_token, roles=["SUPER_ADMIN", "SEC_OPS", "AUDITOR"])
        return {
            "endpoints": self.db.list_endpoints(),
            "releases": self.db.list_releases(),
            "failure_reports": self.db.list_failure_reports(),
        }

    def get_audit_log(self, session_token: str) -> Dict[str, Any]:
        """Return tamper-evident admin audit log and chain integrity status."""
        self._require_admin(session_token, roles=["SUPER_ADMIN", "AUDITOR"])
        valid, count = self.db.verify_audit_chain()
        return {
            "chain_valid": valid,
            "verified_entries": count,
            "entries": self.db.list_audit_entries(),
        }

    @staticmethod
    def _endpoint_eligible_for_release(endpoint_id: str, ring: str, release: Dict[str, Any]) -> bool:
        if release["halted"] or release["stage"] in ("HALTED", "ROLLED_BACK"):
            return False
        stage = release["stage"]
        if stage == "GA":
            return True
        if stage == "PILOT":
            return ring.upper() in ("CANARY", "PILOT")
        if stage == "CANARY":
            if ring.upper() == "CANARY":
                return True
            bucket = int(hashlib.sha256(endpoint_id.encode("utf-8")).hexdigest()[:8], 16) % 100
            return bucket < int(release.get("canary_percent", 0))
        return False

    def check_for_updates(
        self,
        endpoint_id: str,
        hostname: str = "",
        os_version: str = "",
        current_version: str = "",
        current_sequence: int = 0,
        ring: str = "GA",
        emergency_only: bool = False,
    ) -> Dict[str, Any]:
        """Endpoint check-in and signed update retrieval."""
        self.db.upsert_endpoint(
            endpoint_id=endpoint_id,
            hostname=hostname or endpoint_id,
            os_version=os_version,
            ring=ring,
            current_version=current_version,
            current_sequence=current_sequence,
            update_status="CHECKING",
        )
        releases = self.db.list_releases(limit=25)
        for rel in releases:
            if int(rel["sequence"]) <= int(current_sequence):
                continue
            if emergency_only and not rel["emergency"]:
                continue
            if self._endpoint_eligible_for_release(endpoint_id, ring, rel):
                pkg = self.db.get_release_package(rel["release_id"])
                if pkg:
                    return {
                        "update_available": True,
                        "emergency": bool(rel["emergency"]),
                        "release_id": rel["release_id"],
                        "package": pkg,
                        "public_keys_pem": self.get_public_keys_pem(),
                    }
        return {
            "update_available": False,
            "emergency": False,
            "public_keys_pem": self.get_public_keys_pem(),
        }

    def record_endpoint_report(
        self,
        endpoint_id: str,
        hostname: str,
        version: str,
        sequence: int,
        status: str,
        error_message: str = "",
        rolled_back: bool = False,
    ) -> Dict[str, Any]:
        """Record endpoint update outcome; auto-halts staged rollout if failures exceed threshold."""
        st = status.upper()
        self.db.upsert_endpoint(
            endpoint_id=endpoint_id,
            hostname=hostname or endpoint_id,
            current_version=version if st == "UP_TO_DATE" else "",
            current_sequence=sequence if st == "UP_TO_DATE" else 0,
            update_status=st,
            last_error=error_message,
        )
        halted = False
        release_id = ""
        if st in ("FAILED", "ROLLED_BACK"):
            halted, release_id = self.db.record_failure_and_maybe_halt(
                endpoint_id=endpoint_id,
                version=version,
                sequence=sequence,
                reason=error_message or st,
                rolled_back=rolled_back,
            )
            if halted and release_id:
                self.db.append_audit(
                    "SYSTEM_WATCHDOG",
                    "AUTO_GUARD",
                    "AUTO_HALT_ROLLOUT",
                    release_id,
                    f"Halted sequence={sequence} after failure from {endpoint_id}",
                )
        elif st == "UP_TO_DATE":
            self.db.increment_release_success(sequence)

        return {"recorded": True, "rollout_halted": halted, "release_id": release_id}


class _ThreadedHTTPSServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class CentralUpdateHTTPSServer:
    """Strict TLS 1.2+ HTTPS server exposing the Centralized Update Backend API."""

    def __init__(
        self,
        backend: CentralUpdateBackend,
        certfile: Optional[Path] = None,
        keyfile: Optional[Path] = None,
        host: str = "127.0.0.1",
        port: int = 8443,
        ca_certfile: Optional[Path] = None,
        require_client_cert: bool = False,
        use_tls: bool = True,
    ):
        self.backend = backend
        self.host = host
        self.port = port
        self.certfile = Path(certfile) if certfile else None
        self.keyfile = Path(keyfile) if keyfile else None
        self.ca_certfile = Path(ca_certfile) if ca_certfile else None
        self.require_client_cert = require_client_cert
        self.use_tls = bool(use_tls)
        self._httpd: Optional[_ThreadedHTTPSServer] = None
        self._thread: Optional[threading.Thread] = None

    def _build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.certfile), keyfile=str(self.keyfile))
        if self.require_client_cert and self.ca_certfile:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(cafile=str(self.ca_certfile))
        else:
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def start(self) -> int:
        if self._httpd:
            return self.port
        backend_ref = self.backend
        srv_use_tls = self.use_tls

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                logger.debug("HTTPS %s %s", self.client_address[0], redact_sensitive_data(format % args))

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Cache-Control", "no-store")
                cors_origin = os.environ.get("BI_CORS_ALLOWED_ORIGIN", "").strip()
                if cors_origin:
                    self.send_header("Access-Control-Allow-Origin", cors_origin)
                    self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self) -> None:
                self._send_json(204, {})

            def _read_raw(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2 * 1024 * 1024:
                    return b""
                return self.rfile.read(length)

            def _read_json(self) -> Dict[str, Any]:
                raw = self._read_raw()
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))

            def _bearer_token(self) -> str:
                auth_hdr = self.headers.get("Authorization", "")
                if auth_hdr.startswith("Bearer "):
                    return auth_hdr[7:].strip()
                return ""

            def _client_ip(self) -> str:
                xff = self.headers.get("X-Forwarded-For", "").strip()
                if xff:
                    return xff.split(",")[0].strip()
                return str(self.client_address[0]) if self.client_address else ""

            def _send_static(self, file_path: Path, content_type: str) -> None:
                if not file_path.exists():
                    self._send_json(404, {"error": "Not found"})
                    return
                body = file_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                path = urlparse(self.path).path
                try:
                    web_dir = Path(__file__).resolve().parent.parent.parent / "web"
                    if path in ("/", "/index.html"):
                        self._send_static(web_dir / "index.html", "text/html; charset=utf-8")
                        return
                    if path in ("/styles.css", "/web/styles.css"):
                        self._send_static(web_dir / "styles.css", "text/css; charset=utf-8")
                        return
                    if path in ("/app.js", "/web/app.js"):
                        self._send_static(web_dir / "app.js", "application/javascript; charset=utf-8")
                        return
                    if path in ("/dashboard", "/dashboard.html"):
                        self._send_static(web_dir / "dashboard.html", "text/html; charset=utf-8")
                        return
                    if path == "/dashboard.css":
                        self._send_static(web_dir / "dashboard.css", "text/css; charset=utf-8")
                        return
                    if path == "/dashboard.js":
                        self._send_static(web_dir / "dashboard.js", "application/javascript; charset=utf-8")
                        return
                    if path in ("/privacy", "/privacy.html"):
                        self._send_static(web_dir / "privacy.html", "text/html; charset=utf-8")
                        return
                    if path in ("/terms", "/terms.html"):
                        self._send_static(web_dir / "terms.html", "text/html; charset=utf-8")
                        return
                    if path in ("/refund", "/refund.html"):
                        self._send_static(web_dir / "refund.html", "text/html; charset=utf-8")
                        return
                    if path == "/api/v1/health":
                        forwarded_https = self.headers.get("X-Forwarded-Proto", "").strip().lower() == "https"
                        schema_ready = False
                        schema_ver = 0
                        try:
                            with backend_ref.accounts.db._connect() as conn:
                                r = conn.execute("SELECT MAX(version) AS v FROM schema_meta").fetchone()
                                schema_ver = int(r["v"]) if r and r["v"] is not None else 0
                                schema_ready = schema_ver >= backend_ref.accounts.db.SCHEMA_VERSION
                        except Exception:
                            schema_ready = False
                        persistent_flag = os.environ.get("BI_STORAGE_PERSISTENT", "").strip() == "1"
                        if backend_ref.accounts.db.is_postgres:
                            persistence_mode = "persistent_postgres"
                        elif persistent_flag:
                            persistence_mode = "persistent_disk"
                        else:
                            persistence_mode = "ephemeral_testing"
                        self._send_json(
                            200,
                            {
                                "status": "ok",
                                "tls": bool(srv_use_tls or forwarded_https),
                                "proxy_tls": not srv_use_tls,
                                "service": "BI-Central-Update",
                                "db_engine": backend_ref.accounts.db.engine_name,
                                "accounts_db": "ok" if schema_ready else "degraded",
                                "schema_version": schema_ver,
                                "schema_ready": schema_ready,
                                "storage_persistence": persistence_mode,
                                "durable_persistence": bool(backend_ref.accounts.db.is_postgres or persistent_flag),
                                "email_mode": backend_ref.accounts.email_adapter.mode_name,
                                "production_ready": bool(schema_ready and backend_ref.accounts.email_adapter.mode_name == "RESEND_LIVE"),
                            },
                        )
                    elif path == "/api/v1/auth/session":
                        prof = backend_ref.accounts.get_profile(self._bearer_token())
                        if not prof:
                            self._send_json(401, {"valid": False, "error": "Authentication required."})
                        else:
                            self._send_json(200, {"valid": True, "profile": prof})
                    elif path == "/api/v1/admin/fleet":
                        res = backend_ref.get_fleet_update_status(self._bearer_token())
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/audit":
                        res = backend_ref.get_audit_log(self._bearer_token())
                        self._send_json(200, res)
                    elif path == "/api/v1/account/profile":
                        prof = backend_ref.accounts.get_profile(self._bearer_token())
                        if not prof:
                            self._send_json(401, {"error": "Authentication required."})
                        else:
                            self._send_json(200, prof)
                    elif path == "/api/v1/subscriptions/plans":
                        self._send_json(200, {"plans": backend_ref.subscriptions.get_configurable_plans()})
                    elif path == "/api/v1/subscriptions/status":
                        ok, res = backend_ref.subscriptions.get_user_subscription_state(self._bearer_token())
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/payments/history":
                        ok, res = backend_ref.subscriptions.get_user_payment_history(self._bearer_token())
                        self._send_json(200 if ok else 401, {"payments": res} if ok else {"error": "Authentication required."})
                    elif path == "/api/v1/payments/gateways":
                        self._send_json(200, backend_ref.subscriptions.get_payment_gateway_capabilities())
                    elif path == "/api/v1/payments/links":
                        self._send_json(200, {"links": backend_ref.subscriptions.get_payment_link_catalog()})
                    elif path == "/api/v1/payments/status":
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        ok, res = backend_ref.subscriptions.get_user_payment_status(
                            self._bearer_token(),
                            order_id=qs.get("order_id", [""])[0],
                            reference_id=qs.get("reference_id", [""])[0],
                        )
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/support/info":
                        self._send_json(200, backend_ref.accounts.get_support_info())
                    elif path == "/api/v1/support/tickets":
                        ok, tickets = backend_ref.accounts.list_user_support_tickets(self._bearer_token())
                        self._send_json(200 if ok else 401, {"tickets": tickets} if ok else {"error": "Authentication required."})
                    elif path == "/api/v1/support/ticket":
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        tcode = qs.get("ticket_code", [""])[0]
                        ok, res = backend_ref.accounts.get_user_support_ticket(self._bearer_token(), tcode)
                        self._send_json(200 if ok else (404 if "not found" in res.get("error", "").lower() else 401), res)
                    elif path == "/api/v1/payments/invoice":
                        qs = urlparse(self.path).query
                        oid = ""
                        for part in qs.split("&"):
                            if part.startswith("order_id="):
                                oid = part.split("=", 1)[1]
                        ok, res = backend_ref.subscriptions.get_invoice_details(self._bearer_token(), oid)
                        self._send_json(200 if ok else (404 if "not found" in res.get("error", "").lower() else 401), res)
                    elif path == "/api/v1/usage/status":
                        ok, res = backend_ref.accounts.get_usage_status(self._bearer_token())
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/entitlements":
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        fid = qs.get("feature_id", [None])[0]
                        ok, res = backend_ref.accounts.get_user_entitlements(self._bearer_token(), feature_id=fid)
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/user/dashboard":
                        ok, res = backend_ref.accounts.get_user_dashboard_data(self._bearer_token())
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/admin/overview":
                        backend_ref._require_admin(self._bearer_token())
                        overview = backend_ref.accounts.get_admin_overview()
                        overview["payment_analytics"] = backend_ref.subscriptions.get_admin_payment_analytics()
                        self._send_json(200, overview)
                    elif path == "/api/v1/admin/payments/analytics":
                        backend_ref._require_admin(self._bearer_token())
                        self._send_json(200, backend_ref.subscriptions.get_admin_payment_analytics())
                    elif path == "/api/v1/admin/support/tickets":
                        backend_ref._require_admin(self._bearer_token())
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        df = float(qs["date_from"][0]) if "date_from" in qs and qs["date_from"][0] else None
                        dt = float(qs["date_to"][0]) if "date_to" in qs and qs["date_to"][0] else None
                        res = backend_ref.accounts.admin_list_support_tickets(
                            q=qs.get("q", [""])[0],
                            status_filter=qs.get("status", [None])[0],
                            category_filter=qs.get("category", [None])[0],
                            date_from=df,
                            date_to=dt,
                            sort=qs.get("sort", ["newest"])[0],
                            page=int(qs.get("page", ["1"])[0]),
                            page_size=int(qs.get("page_size", ["25"])[0]),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/support/ticket":
                        backend_ref._require_admin(self._bearer_token())
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        ok, res = backend_ref.accounts.admin_get_support_ticket(qs.get("ticket_code", [""])[0])
                        self._send_json(200 if ok else 404, res)
                    elif path == "/api/v1/admin/logs":
                        backend_ref._require_admin(self._bearer_token())
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        df = float(qs["date_from"][0]) if "date_from" in qs else None
                        dt = float(qs["date_to"][0]) if "date_to" in qs else None
                        logs = backend_ref.accounts.query_central_logs(
                            event_type=qs.get("event_type", [None])[0],
                            severity=qs.get("severity", [None])[0],
                            user_email=qs.get("user", [None])[0],
                            date_from=df,
                            date_to=dt,
                        )
                        self._send_json(200, {"logs": logs})
                    elif path == "/api/v1/admin/email-logs":
                        backend_ref._require_admin(self._bearer_token())
                        self._send_json(200, {"email_logs": backend_ref.accounts.query_email_delivery_logs()})
                    elif path == "/api/v1/admin/sms-providers":
                        backend_ref._require_admin(self._bearer_token())
                        self._send_json(200, get_sms_provider_catalog())
                    elif path == "/api/v1/admin/users":
                        backend_ref._require_admin(self._bearer_token())
                        self._send_json(200, {"users": backend_ref.subscriptions.admin_list_users()})
                    elif path == "/api/v1/admin/payments":
                        backend_ref._require_admin(self._bearer_token())
                        from urllib.parse import parse_qs
                        qs = parse_qs(urlparse(self.path).query)
                        st_filter = qs.get("status", [None])[0]
                        self._send_json(200, {"payments": backend_ref.subscriptions.admin_list_payments(status_filter=st_filter)})
                    elif path == "/api/v1/admin/subscription-events":
                        backend_ref._require_admin(self._bearer_token())
                        self._send_json(200, {"events": backend_ref.subscriptions.admin_list_subscription_events()})
                    else:
                        self._send_json(404, {"error": "Not found"})
                except PermissionError as e:
                    self._send_json(403, {"error": str(e)})
                except Exception as e:
                    self._send_json(500, {"error": redact_sensitive_data(str(e))})

            def do_POST(self) -> None:
                path = urlparse(self.path).path
                try:
                    if path == "/api/v1/payments/razorpay/webhook":
                        raw_body = self._read_raw()
                        sig = self.headers.get("X-Razorpay-Signature", "")
                        evt_id = self.headers.get("X-Razorpay-Event-Id") or None
                        ok, res = backend_ref.subscriptions.process_razorpay_webhook(raw_body, sig, event_id=evt_id)
                        self._send_json(200 if ok else 400, res)
                        return
                    if path == "/api/v1/payments/cashfree/webhook":
                        raw_body = self._read_raw()
                        sig = self.headers.get("x-webhook-signature", "")
                        ts = self.headers.get("x-webhook-timestamp", "")
                        ok, res = backend_ref.subscriptions.process_cashfree_webhook(raw_body, sig, ts)
                        self._send_json(200 if ok else 400, res)
                        return
                    data = self._read_json()
                    if path == "/api/v1/updates/check":
                        res = backend_ref.check_for_updates(
                            endpoint_id=data.get("endpoint_id", "unknown"),
                            hostname=data.get("hostname", ""),
                            os_version=data.get("os_version", ""),
                            current_version=data.get("current_version", ""),
                            current_sequence=int(data.get("current_sequence", 0)),
                            ring=data.get("ring", "GA"),
                            emergency_only=bool(data.get("emergency_only", False)),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/endpoints/report":
                        res = backend_ref.record_endpoint_report(
                            endpoint_id=data.get("endpoint_id", "unknown"),
                            hostname=data.get("hostname", ""),
                            version=data.get("version", ""),
                            sequence=int(data.get("sequence", 0)),
                            status=data.get("status", "UNKNOWN"),
                            error_message=data.get("error_message", ""),
                            rolled_back=bool(data.get("rolled_back", False)),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/login":
                        ok, res = backend_ref.auth.begin_login(data.get("username", ""), data.get("password", ""))
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/admin/2fa/verify":
                        ok, res = backend_ref.auth.complete_2fa(
                            challenge_token=data.get("challenge_token", ""),
                            totp_code=data.get("totp_code"),
                            backup_code=data.get("backup_code"),
                        )
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/admin/logout":
                        revoked = backend_ref.auth.revoke_session(self._bearer_token())
                        self._send_json(200, {"revoked": revoked})
                    elif path == "/api/v1/auth/register":
                        ok, res = backend_ref.accounts.register(
                            email=data.get("email", ""),
                            password=data.get("password", ""),
                            display_name=data.get("display_name", ""),
                        )
                        self._send_json(201 if ok else 400, res)
                    elif path == "/api/v1/auth/otp/send":
                        ok, res = backend_ref.accounts.send_otp(
                            email=data.get("email", ""),
                            purpose=data.get("purpose", "verify_email"),
                            client_ip=self._client_ip(),
                        )
                        self._send_json(200 if ok else 429, res)
                    elif path == "/api/v1/auth/otp/verify":
                        ok, res = backend_ref.accounts.verify_otp(
                            email=data.get("email", ""),
                            otp_code=data.get("otp_code", ""),
                            purpose=data.get("purpose", "verify_email"),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/auth/email-otp/request":
                        ok, res = backend_ref.accounts.request_email_otp_login(
                            email=data.get("email", ""),
                            client_ip=self._client_ip(),
                        )
                        self._send_json(200 if ok else (429 if "wait" in str(res.get("error", "")).lower() or "many" in str(res.get("error", "")).lower() else 400), res)
                    elif path == "/api/v1/auth/email-otp/verify":
                        ok, res = backend_ref.accounts.verify_otp(
                            email=data.get("email", ""),
                            otp_code=data.get("otp_code", ""),
                            purpose="login_otp",
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/auth/login":
                        ok, res = backend_ref.accounts.login(
                            email=data.get("email", ""),
                            password=data.get("password", ""),
                        )
                        self._send_json(200 if ok else 401, res)
                    elif path == "/api/v1/auth/logout":
                        revoked = backend_ref.accounts.logout(self._bearer_token())
                        self._send_json(200, {"revoked": revoked})
                    elif path == "/api/v1/auth/password-reset/request":
                        ok, res = backend_ref.accounts.request_password_reset(email=data.get("email", ""))
                        self._send_json(200 if ok else 429, res)
                    elif path == "/api/v1/auth/password-reset/confirm":
                        ok, res = backend_ref.accounts.confirm_password_reset(
                            email=data.get("email", ""),
                            otp_code=data.get("otp_code", ""),
                            new_password=data.get("new_password", ""),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/subscriptions/verify":
                        ok, res = backend_ref.accounts.verify_server_entitlement(
                            session_token=self._bearer_token(),
                            license_token=data.get("license_token"),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/subscriptions/cancel":
                        ok, res = backend_ref.subscriptions.cancel_user_subscription(self._bearer_token())
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/usage/consume":
                        ok, res = backend_ref.accounts.consume_feature_usage(
                            session_token=self._bearer_token(),
                            feature_id=data.get("feature_id", "advanced_feature"),
                        )
                        code = 200 if ok else (429 if res.get("limit_reached") else 401)
                        self._send_json(code, res)
                    elif path == "/api/v1/payments/order":
                        ok, res = backend_ref.subscriptions.create_payment_order(
                            session_token=self._bearer_token(),
                            plan_id=data.get("plan_id", ""),
                            payment_method=data.get("method", "UPI"),
                            gateway=data.get("gateway", "razorpay"),
                            payment_type=data.get("payment_type", "SUBSCRIPTION"),
                            currency=data.get("currency", "INR"),
                            client_platform=data.get("client_platform", "android"),
                        )
                        code = 200 if ok else (403 if (res.get("payments_enabled") is False or "rbi/fema" in res.get("error", "").lower()) else 400)
                        self._send_json(code, res)
                    elif path == "/api/v1/payments/link":
                        if not backend_ref.subscriptions.is_live_payments_enabled():
                            self._send_json(403, {"error": "Payment links are disabled pending owner approval.", "payments_enabled": False})
                        else:
                            ok, res = backend_ref.subscriptions.create_payment_order(
                                session_token=self._bearer_token(),
                                plan_id=data.get("plan_id", ""),
                                payment_method=data.get("method", "UPI"),
                                gateway=data.get("gateway", "razorpay"),
                                payment_type="ONE_TIME",
                                currency=data.get("currency", "INR"),
                                client_platform=data.get("client_platform", "web"),
                            )
                            self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/payments/razorpay/order":
                        ok, res = backend_ref.subscriptions.create_razorpay_order(
                            session_token=self._bearer_token(),
                            plan_id=data.get("plan_id", ""),
                            payment_method=data.get("method", "upi"),
                        )
                        code = 200 if ok else (403 if res.get("payments_enabled") is False else 400)
                        self._send_json(code, res)
                    elif path == "/api/v1/payments/razorpay/verify":
                        ok, res = backend_ref.subscriptions.verify_razorpay_checkout(
                            session_token=self._bearer_token(),
                            order_id=data.get("order_id", ""),
                            payment_id=data.get("payment_id", ""),
                            signature=data.get("signature", ""),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/payments/cashfree/verify":
                        ok, res = backend_ref.subscriptions.verify_cashfree_checkout(
                            session_token=self._bearer_token(),
                            order_id=data.get("order_id", ""),
                            payment_id=data.get("payment_id", ""),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/payments/link/intent":
                        ok, res = backend_ref.subscriptions.create_payment_link_intent(
                            session_token=self._bearer_token(),
                            plan_id=data.get("plan_id", ""),
                            force_new=bool(data.get("force_new", False)),
                            idempotency_key=str(data.get("idempotency_key", "")),
                        )
                        code = 200 if ok else (401 if "authentication" in res.get("error", "").lower() else 400)
                        self._send_json(code, res)
                    elif path == "/api/v1/payments/reconcile":
                        ok, res = backend_ref.subscriptions.reconcile_user_payment(
                            session_token=self._bearer_token(),
                            order_id=data.get("order_id", ""),
                            reference_id=data.get("reference_id", ""),
                            payment_id=data.get("payment_id", ""),
                        )
                        code = 200 if ok else (401 if "session" in res.get("error", "").lower() or "auth" in res.get("error", "").lower() else 400)
                        self._send_json(code, res)
                    elif path == "/api/v1/admin/payments/reconcile":
                        sess = backend_ref._require_admin(self._bearer_token(), roles=["SUPER_ADMIN", "SEC_OPS"])
                        ok, res = backend_ref.subscriptions.admin_reconcile_payment(
                            order_id=data.get("order_id", ""),
                            payment_id=data.get("payment_id", ""),
                            admin_username=sess.get("username", "admin"),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/support/tickets":
                        ok, res = backend_ref.accounts.create_support_ticket(
                            session_token=self._bearer_token(),
                            category=data.get("category", "GENERAL"),
                            subject=data.get("subject", ""),
                            description=data.get("description", ""),
                            payment_ref=data.get("payment_ref", ""),
                        )
                        code = 200 if ok else (401 if "authentication" in res.get("error", "").lower() else 400)
                        self._send_json(code, res)
                    elif path == "/api/v1/admin/support/reply":
                        sess = backend_ref._require_admin(self._bearer_token(), roles=["SUPER_ADMIN", "SEC_OPS"])
                        ok, res = backend_ref.accounts.admin_reply_support_ticket(
                            ticket_code=data.get("ticket_code", ""),
                            message=data.get("message", ""),
                            new_status=data.get("status", "IN_PROGRESS"),
                            admin_username=sess.get("username", "admin"),
                            idempotency_key=data.get("idempotency_key", ""),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/admin/support/note":
                        sess = backend_ref._require_admin(self._bearer_token(), roles=["SUPER_ADMIN", "SEC_OPS"])
                        ok, res = backend_ref.accounts.admin_add_support_note(
                            ticket_code=data.get("ticket_code", ""),
                            note=data.get("note", ""),
                            admin_username=sess.get("username", "admin"),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/admin/plans/configure":
                        sess = backend_ref._require_admin(self._bearer_token(), roles=["SUPER_ADMIN", "SEC_OPS"])
                        res = backend_ref.subscriptions.admin_configure_plan(
                            plan_id=data.get("plan_id", ""),
                            name=data.get("name", ""),
                            price_paise=int(data.get("price_paise", 0)),
                            billing_period=data.get("billing_period", "monthly"),
                            active=bool(data.get("active", False)),
                            pricing_confirmed=bool(data.get("pricing_confirmed", False)),
                            admin_username=sess.get("username", "admin"),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/users/status":
                        sess = backend_ref._require_admin(self._bearer_token(), roles=["SUPER_ADMIN", "SEC_OPS"])
                        ok, res = backend_ref.subscriptions.admin_set_account_status(
                            email=data.get("email", ""),
                            status=data.get("status", "ACTIVE"),
                            reason=data.get("reason", "Admin update"),
                            admin_username=sess.get("username", "admin"),
                        )
                        self._send_json(200 if ok else 400, res)
                    elif path == "/api/v1/admin/publish":
                        res = backend_ref.publish_update(
                            session_token=self._bearer_token(),
                            version=data["version"],
                            signatures=data.get("signatures", []),
                            cve_advisories=data.get("cve_advisories"),
                            domain_reputations=data.get("domain_reputations"),
                            channel=data.get("channel", "WEEKLY"),
                            stage=data.get("stage", "CANARY"),
                            canary_percent=int(data.get("canary_percent", 25)),
                            emergency=bool(data.get("emergency", False)),
                            failure_threshold=int(data.get("failure_threshold", 2)),
                            notes=data.get("notes", ""),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/emergency":
                        res = backend_ref.trigger_emergency_update(
                            session_token=self._bearer_token(),
                            version=data["version"],
                            signatures=data.get("signatures", []),
                            cve_advisories=data.get("cve_advisories"),
                            domain_reputations=data.get("domain_reputations"),
                            notes=data.get("notes", "Emergency security update"),
                        )
                        self._send_json(200, res)
                    elif path == "/api/v1/admin/stage":
                        ok = backend_ref.advance_stage(
                            session_token=self._bearer_token(),
                            release_id=data["release_id"],
                            new_stage=data["stage"],
                            canary_percent=int(data.get("canary_percent", 100)),
                        )
                        self._send_json(200 if ok else 404, {"updated": ok})
                    elif path == "/api/v1/admin/rollback":
                        ok = backend_ref.rollback_release(
                            session_token=self._bearer_token(),
                            release_id=data["release_id"],
                            reason=data.get("reason", "Admin rollback"),
                        )
                        self._send_json(200 if ok else 404, {"rolled_back": ok})
                    else:
                        self._send_json(404, {"error": "Not found"})
                except PermissionError as e:
                    self._send_json(403, {"error": str(e)})
                except (KeyError, ValueError) as e:
                    self._send_json(400, {"error": redact_sensitive_data(str(e))})
                except Exception as e:
                    self._send_json(500, {"error": redact_sensitive_data(str(e))})

        httpd = _ThreadedHTTPSServer((self.host, self.port), Handler)
        if self.use_tls:
            ssl_ctx = self._build_ssl_context()
            httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.port = httpd.server_address[1]
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True, name="BI-CentralUpdateHTTPS")
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None
