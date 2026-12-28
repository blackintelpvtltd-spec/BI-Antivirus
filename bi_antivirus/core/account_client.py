"""
BI Antivirus (Windows) - Account & Subscription Client.

Supports HTTPS backend communication (via BI_ACCOUNT_API_URL env var) and
an encrypted-at-rest local QA/offline mode using AccountService + EncryptedAtRestStore
without ever embedding provider API keys or storing plaintext passwords/OTPs.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from ..backend.account_service import AccountDatabase, AccountService, MockEmailAdapter
from ..backend.security import EncryptedAtRestStore
from ..config import DATA_DIR


class WindowsAccountClient:
    """Client-side Windows account, OTP, session, and subscription manager."""

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        backend_url: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
    ):
        self.data_dir = Path(data_dir or DATA_DIR)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.backend_url = (backend_url or os.environ.get("BI_ACCOUNT_API_URL", "")).strip().rstrip("/")
        self.ssl_context = ssl_context
        self._store = EncryptedAtRestStore(key_path=self.data_dir / "account_session.key")
        self._session_file = self.data_dir / "account_session.enc.json"
        self._local_mock_email = MockEmailAdapter()
        self._local_service: Optional[AccountService] = None

    def _get_local_service(self) -> AccountService:
        if self._local_service is None:
            db = AccountDatabase(self.data_dir / "local_accounts_qa.db")
            self._local_service = AccountService(db=db, email_adapter=self._local_mock_email)
        return self._local_service

    def _post_json(self, path: str, payload: Dict[str, Any], token: str = "") -> Tuple[bool, Dict[str, Any]]:
        if not self.backend_url:
            return False, {"error": "No remote backend URL configured."}
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"{self.backend_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10, context=self.ssl_context) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return 200 <= resp.status < 300, data
        except urllib.error.HTTPError as exc:
            try:
                err_data = json.loads(exc.read().decode("utf-8"))
            except Exception:
                err_data = {"error": f"HTTP {exc.code}"}
            return False, err_data
        except Exception as exc:
            return False, {"error": f"Network error: {type(exc).__name__}"}

    def _get_json(self, path: str, token: str = "") -> Tuple[bool, Dict[str, Any]]:
        if not self.backend_url:
            return False, {"error": "No remote backend URL configured."}
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{self.backend_url}{path}", headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10, context=self.ssl_context) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return False, json.loads(exc.read().decode("utf-8"))
            except Exception:
                return False, {"error": f"HTTP {exc.code}"}
        except Exception as exc:
            return False, {"error": f"Network error: {type(exc).__name__}"}

    def save_session(self, session_data: Dict[str, Any]) -> None:
        enc = self._store.encrypt_json(session_data, aad=b"win_account_session_v1")
        self._session_file.write_text(json.dumps({"enc": enc}), encoding="utf-8")

    def load_session(self) -> Optional[Dict[str, Any]]:
        if not self._session_file.exists():
            return None
        try:
            wrapper = json.loads(self._session_file.read_text(encoding="utf-8"))
            return self._store.decrypt_json(wrapper["enc"], aad=b"win_account_session_v1")
        except Exception:
            return None

    def clear_session(self) -> None:
        if self._session_file.exists():
            self._session_file.unlink()

    def register(self, email: str, password: str, display_name: str = "") -> Tuple[bool, Dict[str, Any]]:
        if self.backend_url:
            return self._post_json("/api/v1/auth/register", {"email": email, "password": password, "display_name": display_name})
        return self._get_local_service().register(email=email, password=password, display_name=display_name)

    def send_otp(self, email: str, purpose: str = "verify_email") -> Tuple[bool, Dict[str, Any]]:
        if self.backend_url:
            return self._post_json("/api/v1/auth/otp/send", {"email": email, "purpose": purpose})
        return self._get_local_service().send_otp(email=email, purpose=purpose)

    def verify_otp(self, email: str, otp_code: str, purpose: str = "verify_email") -> Tuple[bool, Dict[str, Any]]:
        if self.backend_url:
            return self._post_json("/api/v1/auth/otp/verify", {"email": email, "otp_code": otp_code, "purpose": purpose})
        return self._get_local_service().verify_otp(email=email, otp_code=otp_code, purpose=purpose)

    def reset_password(self, email: str, otp_code: str, new_password: str) -> Tuple[bool, Dict[str, Any]]:
        if self.backend_url:
            return self._post_json(
                "/api/v1/auth/password-reset/confirm",
                {"email": email, "otp_code": otp_code, "new_password": new_password},
            )
        return self._get_local_service().confirm_password_reset(email=email, otp_code=otp_code, new_password=new_password)

    def login(self, email: str, password: str) -> Tuple[bool, Dict[str, Any]]:
        ok, res = (
            self._post_json("/api/v1/auth/login", {"email": email, "password": password})
            if self.backend_url
            else self._get_local_service().login(email=email, password=password)
        )
        if ok:
            self.save_session(res)
        return ok, res

    def logout(self) -> bool:
        sess = self.load_session()
        tok = (sess or {}).get("session_token", "")
        self.clear_session()
        if not tok:
            return False
        if self.backend_url:
            ok, _ = self._post_json("/api/v1/auth/logout", {}, token=tok)
            return ok
        return self._get_local_service().logout(tok)

    def get_current_account_summary(self) -> Dict[str, Any]:
        sess = self.load_session()
        if not sess:
            return {
                "signed_in": False,
                "email": None,
                "tier": "FREE",
                "plan_name": "Guest / Local Free Mode",
                "mode": "REMOTE" if self.backend_url else "LOCAL_QA_MODE",
            }
        tok = sess.get("session_token", "")
        if self.backend_url and tok:
            ok, prof = self._get_json("/api/v1/account/profile", token=tok)
            if ok:
                return {
                    "signed_in": True,
                    "email": prof.get("email"),
                    "display_name": prof.get("display_name", ""),
                    "email_verified": prof.get("email_verified", False),
                    "tier": prof.get("tier", "FREE"),
                    "plan_name": "BI Antivirus Free Plan" if prof.get("tier", "FREE") == "FREE" else "BI Antivirus Premium",
                    "mode": "REMOTE",
                }
        user = sess.get("user", {})
        sub = sess.get("subscription", {})
        tier = sub.get("tier", "FREE")
        return {
            "signed_in": True,
            "email": user.get("email"),
            "display_name": user.get("display_name", ""),
            "email_verified": user.get("email_verified", False),
            "tier": tier,
            "plan_name": "BI Antivirus Free Plan" if tier == "FREE" else "BI Antivirus Premium",
            "mode": "LOCAL_QA_MODE" if not self.backend_url else "REMOTE_CACHED",
        }
