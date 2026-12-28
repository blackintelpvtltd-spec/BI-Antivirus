"""
BI Antivirus (Windows) - Interactive Login, Sign Up, 6-Digit OTP & Account Dialog.
Uses WindowsAccountClient for remote HTTPS backend sync or safe local encrypted QA mode.
"""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional

from bi_antivirus.config import THEME
from bi_antivirus.core.account_client import WindowsAccountClient


class AccountDialog(tk.Toplevel):
    """Black & Gold interactive Account, OTP Verification & Subscription Status dialog."""

    def __init__(
        self,
        parent,
        client: Optional[WindowsAccountClient] = None,
        on_account_changed: Optional[Callable[[], None]] = None,
    ):
        super().__init__(parent)
        self.title("BI Antivirus — Account & Subscription")
        self.configure(bg=THEME["bg_darkest"])
        self.geometry("460x560")
        self.resizable(False, False)

        self.client = client or WindowsAccountClient()
        self.on_account_changed = on_account_changed
        self.mode_var = tk.StringVar(value="LOGIN")
        self.status_var = tk.StringVar(value="")
        self.otp_purpose = "verify_email"

        self._build_ui()
        self._refresh_view()

    def _build_ui(self) -> None:
        header = tk.Frame(self, bg=THEME["bg_panel"], padx=16, pady=12)
        header.pack(fill="x")
        tk.Label(
            header,
            text="BI ANTIVIRUS ACCOUNT",
            bg=THEME["bg_panel"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 13, "bold"),
        ).pack(anchor="w")
        self.mode_lbl = tk.Label(
            header,
            text="",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
        )
        self.mode_lbl.pack(anchor="w", pady=(2, 0))

        self.body = tk.Frame(self, bg=THEME["bg_darkest"], padx=18, pady=12)
        self.body.pack(fill="both", expand=True)

        # Signed-in summary card
        self.profile_frame = tk.Frame(self.body, bg=THEME["bg_panel"], padx=14, pady=14)
        self.profile_email_lbl = tk.Label(
            self.profile_frame, text="", bg=THEME["bg_panel"], fg=THEME["text_primary"], font=(THEME["font_family"], 11, "bold")
        )
        self.profile_email_lbl.pack(anchor="w")
        self.profile_plan_lbl = tk.Label(
            self.profile_frame, text="", bg=THEME["bg_panel"], fg=THEME["accent_primary"], font=(THEME["font_family"], 10)
        )
        self.profile_plan_lbl.pack(anchor="w", pady=(4, 0))
        self.profile_sub_lbl = tk.Label(
            self.profile_frame,
            text="Paid Premium plans remain inactive until official pricing & credentials are configured.",
            bg=THEME["bg_panel"],
            fg=THEME["text_secondary"],
            font=(THEME["font_family"], 8),
            wraplength=390,
            justify="left",
        )
        self.profile_sub_lbl.pack(anchor="w", pady=(6, 10))
        ttk.Button(self.profile_frame, text="Sign Out", style="Secondary.TButton", command=self._handle_logout).pack(fill="x")

        # Auth form frame
        self.auth_frame = tk.Frame(self.body, bg=THEME["bg_darkest"])

        tabs = tk.Frame(self.auth_frame, bg=THEME["bg_darkest"])
        tabs.pack(fill="x", pady=(0, 10))
        for key, label in [("LOGIN", "Sign In"), ("REGISTER", "Sign Up"), ("OTP", "Verify OTP"), ("RESET", "Reset")]:
            ttk.Button(tabs, text=label, style="Secondary.TButton", command=lambda k=key: self._set_mode(k)).pack(
                side="left", expand=True, fill="x", padx=2
            )

        tk.Label(self.auth_frame, text="Email Address", bg=THEME["bg_darkest"], fg=THEME["text_secondary"]).pack(anchor="w")
        self.email_entry = tk.Entry(self.auth_frame, bg=THEME["bg_panel"], fg=THEME["text_primary"], insertbackground=THEME["accent_primary"])
        self.email_entry.pack(fill="x", pady=(2, 8), ipady=4)

        self.name_lbl = tk.Label(self.auth_frame, text="Display Name (Optional)", bg=THEME["bg_darkest"], fg=THEME["text_secondary"])
        self.name_entry = tk.Entry(self.auth_frame, bg=THEME["bg_panel"], fg=THEME["text_primary"], insertbackground=THEME["accent_primary"])

        self.pw_lbl = tk.Label(self.auth_frame, text="Password (min 8 chars)", bg=THEME["bg_darkest"], fg=THEME["text_secondary"])
        self.pw_entry = tk.Entry(self.auth_frame, show="*", bg=THEME["bg_panel"], fg=THEME["text_primary"], insertbackground=THEME["accent_primary"])

        self.otp_lbl = tk.Label(self.auth_frame, text="6-Digit Email OTP (5 min expiry)", bg=THEME["bg_darkest"], fg=THEME["text_secondary"])
        self.otp_entry = tk.Entry(self.auth_frame, bg=THEME["bg_panel"], fg=THEME["text_primary"], insertbackground=THEME["accent_primary"])

        self.submit_btn = ttk.Button(self.auth_frame, text="Sign In", style="Accent.TButton", command=self._handle_submit)
        self.resend_btn = ttk.Button(self.auth_frame, text="Send / Resend 6-Digit OTP", style="Secondary.TButton", command=self._handle_resend_otp)

        self.status_lbl = tk.Label(
            self.body,
            textvariable=self.status_var,
            bg=THEME["bg_darkest"],
            fg=THEME["accent_primary"],
            font=(THEME["font_family"], 9),
            wraplength=410,
            justify="left",
        )
        self.status_lbl.pack(side="bottom", fill="x", pady=(8, 0))

    def _set_mode(self, mode: str) -> None:
        self.mode_var.set(mode)
        self.status_var.set("")
        self._layout_form()

    def _layout_form(self) -> None:
        for w in [self.name_lbl, self.name_entry, self.pw_lbl, self.pw_entry, self.otp_lbl, self.otp_entry, self.submit_btn, self.resend_btn]:
            w.pack_forget()

        mode = self.mode_var.get()
        if mode == "REGISTER":
            self.name_lbl.pack(anchor="w")
            self.name_entry.pack(fill="x", pady=(2, 8), ipady=4)
        if mode in ("LOGIN", "REGISTER", "RESET"):
            self.pw_lbl.config(text="New Password (min 8 chars)" if mode == "RESET" else "Password (min 8 chars)")
            self.pw_lbl.pack(anchor="w")
            self.pw_entry.pack(fill="x", pady=(2, 8), ipady=4)
        if mode in ("OTP", "RESET"):
            self.otp_lbl.pack(anchor="w")
            self.otp_entry.pack(fill="x", pady=(2, 8), ipady=4)

        btn_text = {
            "LOGIN": "Sign In",
            "REGISTER": "Create Free Account & Send OTP",
            "OTP": "Verify 6-Digit OTP",
            "RESET": "Verify OTP & Reset Password",
        }.get(mode, "Submit")
        self.submit_btn.config(text=btn_text)
        self.submit_btn.pack(fill="x", pady=(6, 4))
        if mode in ("OTP", "RESET"):
            self.resend_btn.pack(fill="x", pady=(2, 0))

    def _refresh_view(self) -> None:
        summary = self.client.get_current_account_summary()
        mode_note = (
            f"Connected Backend: {self.client.backend_url}"
            if self.client.backend_url
            else "Local QA Test Mode (live email delivery requires backend + Resend)"
        )
        self.mode_lbl.config(text=mode_note)
        self.profile_frame.pack_forget()
        self.auth_frame.pack_forget()

        if summary.get("signed_in"):
            email = summary.get("email") or "Registered User"
            verified = "Email Verified" if summary.get("email_verified") else "Pending Verification"
            self.profile_email_lbl.config(text=f"{email} ({verified})")
            self.profile_plan_lbl.config(text=f"Plan: {summary.get('plan_name', 'BI Antivirus Free Plan')} [{summary.get('tier', 'FREE')}]")
            self.profile_frame.pack(fill="x")
        else:
            self.auth_frame.pack(fill="both", expand=True)
            self._layout_form()

    def _handle_submit(self) -> None:
        mode = self.mode_var.get()
        email = self.email_entry.get().strip()
        pw = self.pw_entry.get()
        otp = self.otp_entry.get().strip()
        name = self.name_entry.get().strip()

        if mode == "REGISTER":
            ok, res = self.client.register(email, pw, name)
            self.status_var.set(res.get("message") or res.get("error", "Registration failed."))
            if ok:
                self.otp_purpose = "verify_email"
                self._set_mode("OTP")
                self.status_var.set(res.get("message", "Account created on Free Plan. Enter 6-digit OTP."))
        elif mode == "OTP":
            ok, res = self.client.verify_otp(email, otp, purpose=self.otp_purpose)
            self.status_var.set("Email verified! You may now sign in." if ok else res.get("error", "OTP verification failed."))
            if ok:
                self._set_mode("LOGIN")
                self.status_var.set("Email verified! You may now sign in.")
        elif mode == "LOGIN":
            ok, res = self.client.login(email, pw)
            if ok:
                self.pw_entry.delete(0, tk.END)
                self.status_var.set("Signed in on BI Antivirus Free Plan.")
                self._refresh_view()
                if self.on_account_changed:
                    self.on_account_changed()
            else:
                self.status_var.set(res.get("error", "Sign in failed."))
                if res.get("email_verification_required"):
                    self.otp_purpose = "verify_email"
                    self._set_mode("OTP")
                    self.status_var.set(res.get("error", "Email verification required."))
        elif mode == "RESET":
            ok, res = self.client.reset_password(email, otp, pw)
            self.status_var.set(res.get("message") if ok else res.get("error", "Password reset failed."))
            if ok:
                self.pw_entry.delete(0, tk.END)
                self.otp_entry.delete(0, tk.END)
                self._set_mode("LOGIN")

    def _handle_resend_otp(self) -> None:
        email = self.email_entry.get().strip()
        purpose = "password_reset" if self.mode_var.get() == "RESET" else "verify_email"
        self.otp_purpose = purpose
        ok, res = self.client.send_otp(email, purpose=purpose)
        self.status_var.set(res.get("message") if ok else res.get("error", "Could not send OTP."))

    def _handle_logout(self) -> None:
        self.client.logout()
        self.status_var.set("Signed out safely.")
        self._refresh_view()
        if self.on_account_changed:
            self.on_account_changed()
