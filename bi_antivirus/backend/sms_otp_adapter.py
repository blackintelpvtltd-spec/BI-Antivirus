"""
BI Antivirus - Indian SMS OTP Provider Adapter (Disabled by Default Pending Owner Approval).

Resend is an email provider, not an SMS provider.
This module prepares compatible Indian SMS OTP adapters (MSG91, 2Factor, Twilio)
with TRAI DLT compliance fields and strict BI_SMS_LIVE_ENABLED=0 gating.
Never activates paid SMS credits or logs API keys / OTP codes.
"""

from __future__ import annotations

import json
import logging
import os
import re
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("bi_antivirus.backend.sms_otp")

INDIAN_E164_RE = re.compile(r"^\+91[6-9]\d{9}$")


def is_sms_live_enabled() -> bool:
    return os.environ.get("BI_SMS_LIVE_ENABLED", "0").strip() == "1"


def get_sms_provider_catalog() -> Dict[str, Any]:
    """Return factual Indian SMS OTP provider comparison & current configuration status."""
    selected = (os.environ.get("BI_SMS_PROVIDER") or "none").strip().lower()
    return {
        "live_enabled": is_sms_live_enabled(),
        "selected_provider": selected,
        "dlt_required_for_india": True,
        "providers": [
            {
                "id": "msg91",
                "name": "MSG91",
                "india_otp_rate": "~₹0.18–₹0.25/SMS + 18% GST",
                "free_trial": "Limited developer signup trial credits",
                "dlt_required": True,
                "configured": bool(os.environ.get("BI_MSG91_AUTH_KEY") and os.environ.get("BI_MSG91_TEMPLATE_ID")),
            },
            {
                "id": "2factor",
                "name": "2Factor.in",
                "india_otp_rate": "~₹0.18/SMS domestic OTP",
                "free_trial": "Complimentary trial OTP credits on signup",
                "dlt_required": True,
                "configured": bool(os.environ.get("BI_TWOFACTOR_API_KEY")),
            },
            {
                "id": "twilio",
                "name": "Twilio",
                "india_otp_rate": "~$0.0832/SMS (~₹7.5–₹8+/SMS)",
                "free_trial": "Free trial balance (verified numbers only)",
                "dlt_required": True,
                "configured": bool(os.environ.get("BI_TWILIO_ACCOUNT_SID") and os.environ.get("BI_TWILIO_AUTH_TOKEN")),
            },
        ],
    }


class SmsOtpProviderAdapter:
    mode_name: str = "UNCONFIGURED"

    @staticmethod
    def is_valid_indian_phone(phone: str) -> bool:
        return bool(INDIAN_E164_RE.match((phone or "").strip()))

    def send_sms_otp(self, phone_e164: str, otp_code: str) -> Tuple[bool, str]:
        raise NotImplementedError


class UnconfiguredSmsAdapter(SmsOtpProviderAdapter):
    mode_name = "SMS_DISABLED_PENDING_APPROVAL"

    def send_sms_otp(self, phone_e164: str, otp_code: str) -> Tuple[bool, str]:
        return False, "Indian SMS OTP is disabled pending owner provider selection, DLT setup, and approval."


class Msg91SmsAdapter(SmsOtpProviderAdapter):
    mode_name = "MSG91"

    def __init__(self, auth_key: Optional[str] = None, template_id: Optional[str] = None):
        self.auth_key = (auth_key if auth_key is not None else os.environ.get("BI_MSG91_AUTH_KEY", "")).strip()
        self.template_id = (template_id if template_id is not None else os.environ.get("BI_MSG91_TEMPLATE_ID", "")).strip()

    def send_sms_otp(self, phone_e164: str, otp_code: str) -> Tuple[bool, str]:
        if not is_sms_live_enabled():
            return False, "SMS OTP disabled (BI_SMS_LIVE_ENABLED=0)."
        if not self.is_valid_indian_phone(phone_e164):
            return False, "Invalid Indian mobile number (+91XXXXXXXXXX required)."
        if not self.auth_key or not self.template_id:
            return False, "MSG91 credentials/template ID not configured."
        mobile = phone_e164.lstrip("+")
        payload = json.dumps({"template_id": self.template_id, "mobile": mobile, "otp": otp_code}).encode("utf-8")
        req = urllib.request.Request(
            "https://control.msg91.com/api/v5/otp",
            data=payload,
            headers={"authkey": self.auth_key, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True, "SMS OTP queued via MSG91."
            return False, "MSG91 rejected SMS OTP request."
        except Exception as exc:
            logger.warning("MSG91 SMS error: %s", type(exc).__name__)
            return False, "MSG91 SMS delivery failed."


class TwoFactorSmsAdapter(SmsOtpProviderAdapter):
    mode_name = "2FACTOR"

    def __init__(self, api_key: Optional[str] = None, template_name: Optional[str] = None):
        self.api_key = (api_key if api_key is not None else os.environ.get("BI_TWOFACTOR_API_KEY", "")).strip()
        self.template_name = (template_name if template_name is not None else os.environ.get("BI_TWOFACTOR_TEMPLATE", "BIAntivirusOTP")).strip()

    def send_sms_otp(self, phone_e164: str, otp_code: str) -> Tuple[bool, str]:
        if not is_sms_live_enabled():
            return False, "SMS OTP disabled (BI_SMS_LIVE_ENABLED=0)."
        if not self.is_valid_indian_phone(phone_e164):
            return False, "Invalid Indian mobile number (+91XXXXXXXXXX required)."
        if not self.api_key:
            return False, "2Factor API key not configured."
        safe_phone = urllib.parse.quote(phone_e164, safe="")
        safe_otp = urllib.parse.quote(otp_code, safe="")
        safe_tpl = urllib.parse.quote(self.template_name, safe="")
        url = f"https://2factor.in/API/V1/{self.api_key}/SMS/{safe_phone}/{safe_otp}/{safe_tpl}"
        try:
            with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True, "SMS OTP queued via 2Factor."
            return False, "2Factor rejected SMS OTP request."
        except Exception as exc:
            logger.warning("2Factor SMS error: %s", type(exc).__name__)
            return False, "2Factor SMS delivery failed."
