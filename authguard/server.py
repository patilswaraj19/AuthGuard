"""HTTP server, security middleware, CSRF/session handling, and REST API for AuthGuard."""

from __future__ import annotations

import json
import mimetypes
import re
from datetime import datetime, timezone
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import __version__, config
from .database import Database
from .security import (
    build_otpauth_uri,
    constant_time_equals,
    detect_injection_attempt,
    evaluate_password,
    generate_token,
    generate_totp_code,
    generate_totp_secret,
    hash_password,
    hash_token,
    sanitize_text,
    validate_email,
    validate_full_name,
    validate_username,
    verify_password,
    verify_totp_code,
)

MAX_BODY_BYTES = 64 * 1024  # 64 KB cap against payload DoS

# Dummy scrypt hash used for constant-time timing mitigation when user is not found
_DUMMY_HASH, _ = hash_password("DummyTimingShield#99123!")

CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _seconds_until(iso_ts: str | None) -> int:
    if not iso_ts:
        return 0
    try:
        target = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        return max(0, int((target - datetime.now(timezone.utc)).total_seconds()))
    except ValueError:
        return 0


class AuthGuardHandler(BaseHTTPRequestHandler):
    """Secure HTTP request handler for AuthGuard web UI and REST API."""

    server_version = "AuthGuard/1.0"
    sys_version = ""

    @property
    def db(self) -> Database:
        return self.server.db  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        if getattr(self.server, "quiet", False):
            return
        print(f"[AuthGuard] {self.client_address[0]} - {format % args}")

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------
    def _apply_security_headers(self, is_api: bool = False) -> None:
        self.send_header("Content-Security-Policy", CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        if is_api:
            self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, private")
            self.send_header("Pragma", "no-cache")

    def _build_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: int,
        http_only: bool = True,
    ) -> str:
        parts = [f"{name}={value}", "Path=/", "SameSite=Strict", f"Max-Age={max_age}"]
        if http_only:
            parts.append("HttpOnly")
        if config.COOKIE_SECURE:
            parts.append("Secure")
        return "; ".join(parts)

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        *,
        cookies: list[str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._apply_security_headers(is_api=True)
        if cookies:
            for c in cookies:
                self.send_header("Set-Cookie", c)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> tuple[dict[str, Any] | None, str | None]:
        length_header = self.headers.get("Content-Length", "0")
        try:
            length = int(length_header)
        except ValueError:
            return None, "Invalid Content-Length header."
        if length < 0 or length > MAX_BODY_BYTES:
            return None, "Request body exceeds maximum allowed size."
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception:
            return None, "Malformed JSON payload."
        if not isinstance(data, dict):
            return None, "JSON payload must be an object."
        return data, None

    def _get_cookies(self) -> dict[str, str]:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return {}
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            return {}
        return {k: v.value for k, v in jar.items()}

    def _client_ip(self) -> str:
        # Trust socket address by default to prevent spoofed X-Forwarded-For bypass
        return self.client_address[0] if self.client_address else "unknown"

    def _user_agent(self) -> str:
        return sanitize_text(self.headers.get("User-Agent", "Unknown"), 220)

    def _current_session(self) -> tuple[dict[str, Any] | None, str]:
        cookies = self._get_cookies()
        raw_tok = cookies.get(config.SESSION_COOKIE_NAME, "")
        if not raw_tok:
            return None, ""
        sess = self.db.get_valid_session(raw_tok)
        return sess, raw_tok

    def _require_auth(self, *, check_csrf: bool = False, admin_only: bool = False) -> dict[str, Any] | None:
        sess, _ = self._current_session()
        if not sess:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Authentication required. Please sign in."})
            return None
        if check_csrf:
            header_csrf = self.headers.get("X-CSRF-Token", "")
            if not header_csrf or not constant_time_equals(hash_token(header_csrf), sess["csrf_token_hash"]):
                ip = self._client_ip()
                ua = self._user_agent()
                self.db.create_alert(
                    "CSRF_BLOCKED",
                    "HIGH",
                    f"Blocked state-changing request to {urlparse(self.path).path} due to missing/invalid CSRF token.",
                    ip,
                    ua,
                    user_id=sess["user_id"],
                    username_attempted=sess["username"],
                )
                self.db.log_audit(
                    "CSRF_CHECK",
                    "BLOCKED",
                    f"Invalid CSRF token on {self.command} {urlparse(self.path).path}.",
                    ip,
                    ua,
                    user_id=sess["user_id"],
                    username_attempted=sess["username"],
                )
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing CSRF security token."})
                return None
        if admin_only and sess["role"] != "admin":
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Administrator privileges required."})
            return None
        return sess

    def _issue_session_cookies(self, user_id: int, ip: str, ua: str) -> tuple[str, list[str], dict[str, Any]]:
        raw_session = generate_token(32)
        raw_csrf = generate_token(24)
        sess_info = self.db.create_session(user_id, raw_session, raw_csrf, ip, ua)
        max_age = config.SESSION_TTL_HOURS * 3600
        cookies = [
            self._build_cookie(config.SESSION_COOKIE_NAME, raw_session, max_age=max_age, http_only=True),
            self._build_cookie(config.CSRF_COOKIE_NAME, raw_csrf, max_age=max_age, http_only=False),
        ]
        return raw_csrf, cookies, sess_info

    def _clear_session_cookies(self) -> list[str]:
        return [
            self._build_cookie(config.SESSION_COOKIE_NAME, "", max_age=0, http_only=True),
            self._build_cookie(config.CSRF_COOKIE_NAME, "", max_age=0, http_only=False),
        ]

    def _check_auth_rate_limit(self, endpoint: str) -> bool:
        ip = self._client_ip()
        key = f"{endpoint}:{ip}"
        allowed, retry_after = self.db.check_rate_limit(key)
        if not allowed:
            ua = self._user_agent()
            self.db.create_alert(
                "RATE_LIMIT_EXCEEDED",
                "HIGH",
                f"IP {ip} exceeded authentication rate limit on {endpoint} ({config.RATE_LIMIT_MAX_AUTH_REQUESTS} req/{config.RATE_LIMIT_WINDOW_SECONDS}s).",
                ip,
                ua,
            )
            self.db.log_audit(
                "RATE_LIMIT",
                "BLOCKED",
                f"Rate limit triggered on {endpoint}; retry after {retry_after}s.",
                ip,
                ua,
            )
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": f"Too many authentication requests. Please wait {retry_after} seconds and try again.",
                    "retry_after": retry_after,
                },
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    # ------------------------------------------------------------------
    # HTTP verbs
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "service": "AuthGuard", "version": __version__},
            )
            return

        if path == "/api/auth/me":
            sess, _ = self._current_session()
            if not sess:
                self._send_json(HTTPStatus.OK, {"authenticated": False, "user": None})
                return
            cookies = self._get_cookies()
            csrf = cookies.get(config.CSRF_COOKIE_NAME, "")
            extra_cookies = None
            if not csrf or not constant_time_equals(hash_token(csrf), sess["csrf_token_hash"]):
                # Issue fresh CSRF token synced with active session if missing
                csrf = generate_token(24)
                extra_cookies = [
                    self._build_cookie(
                        config.CSRF_COOKIE_NAME,
                        csrf,
                        max_age=config.SESSION_TTL_HOURS * 3600,
                        http_only=False,
                    )
                ]
                # Re-sync hash directly via database
                user_id = sess["user_id"]
                with self.db._connect() as conn:  # pragma: no cover - safe fallback
                    conn.execute(
                        "UPDATE sessions SET csrf_token_hash = ? WHERE id = ?",
                        (hash_token(csrf), sess["id"]),
                    )
                    conn.commit()
            user = self.db.get_user_by_id(sess["user_id"])
            if not user:
                self._send_json(HTTPStatus.OK, {"authenticated": False, "user": None})
                return
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "user": self.db.sanitize_user(user),
                    "csrf_token": csrf,
                    "session": {
                        "id": sess["id"],
                        "ip_address": sess["ip_address"],
                        "expires_at": sess["expires_at"],
                        "created_at": sess["created_at"],
                    },
                },
                cookies=extra_cookies,
            )
            return

        if path == "/api/dashboard":
            sess = self._require_auth()
            if not sess:
                return
            summary = self.db.get_dashboard_summary(sess["user_id"], sess["role"] == "admin")
            self._send_json(HTTPStatus.OK, summary)
            return

        if path == "/api/alerts":
            sess = self._require_auth()
            if not sess:
                return
            severity = (query.get("severity", [""])[0] or "").upper()
            try:
                limit = int(query.get("limit", ["50"])[0])
            except ValueError:
                limit = 50
            uid = None if sess["role"] == "admin" else sess["user_id"]
            alerts = self.db.list_alerts(user_id=uid, severity=severity or None, limit=limit)
            self._send_json(HTTPStatus.OK, {"alerts": alerts})
            return

        if path == "/api/audit-logs":
            sess = self._require_auth()
            if not sess:
                return
            try:
                limit = int(query.get("limit", ["80"])[0])
            except ValueError:
                limit = 80
            uid = None if sess["role"] == "admin" else sess["user_id"]
            logs = self.db.list_audit_logs(user_id=uid, limit=limit)
            self._send_json(HTTPStatus.OK, {"logs": logs})
            return

        if path == "/api/sessions":
            sess = self._require_auth()
            if not sess:
                return
            uid = None if sess["role"] == "admin" else sess["user_id"]
            sessions = self.db.list_active_sessions(user_id=uid, current_session_id=sess["id"])
            self._send_json(HTTPStatus.OK, {"sessions": sessions})
            return

        if path == "/api/admin/users":
            sess = self._require_auth(admin_only=True)
            if not sess:
                return
            self._send_json(HTTPStatus.OK, {"users": self.db.list_users_for_admin()})
            return

        if path == "/api/admin/db-inspector":
            sess = self._require_auth(admin_only=True)
            if not sess:
                return
            self._send_json(HTTPStatus.OK, self.db.get_db_inspector())
            return

        if path == "/api/admin/notifications-log":
            sess = self._require_auth(admin_only=True)
            if not sess:
                return
            lines: list[str] = []
            if config.NOTIFICATIONS_LOG_PATH.exists():
                try:
                    raw_lines = config.NOTIFICATIONS_LOG_PATH.read_text(encoding="utf-8").splitlines()
                    lines = raw_lines[-25:][::-1]
                except OSError:
                    lines = []
            self._send_json(HTTPStatus.OK, {"notifications": lines})
            return

        if path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        data, err = self._read_json()
        if err is not None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": err})
            return
        body = data or {}

        if path == "/api/password/evaluate":
            pw = str(body.get("password", ""))
            username = str(body.get("username", ""))
            email = str(body.get("email", ""))
            self._send_json(HTTPStatus.OK, evaluate_password(pw, username, email))
            return

        if path == "/api/auth/register":
            self._handle_register(body)
            return

        if path == "/api/auth/login":
            self._handle_login(body)
            return

        if path == "/api/auth/2fa/verify":
            self._handle_mfa_verify(body)
            return

        if path == "/api/auth/logout":
            self._handle_logout()
            return

        if path == "/api/alerts/read-all":
            sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            uid = None if sess["role"] == "admin" else sess["user_id"]
            updated = self.db.mark_all_alerts_read(user_id=uid)
            self._send_json(HTTPStatus.OK, {"updated": updated})
            return

        m_alert = re.match(r"^/api/alerts/(\d+)/read$", path)
        if m_alert:
            sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            alert_id = int(m_alert.group(1))
            uid = None if sess["role"] == "admin" else sess["user_id"]
            ok = self.db.mark_alert_read(alert_id, user_id=uid)
            if not ok:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Alert not found."})
                return
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/sessions/revoke-others":
            sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            revoked = self.db.revoke_other_sessions(sess["user_id"], sess["id"])
            ip, ua = self._client_ip(), self._user_agent()
            self.db.log_audit(
                "SESSIONS_REVOKED",
                "SUCCESS",
                f"Revoked {revoked} other active session(s).",
                ip,
                ua,
                user_id=sess["user_id"],
                username_attempted=sess["username"],
            )
            self._send_json(HTTPStatus.OK, {"revoked": revoked})
            return

        m_sess = re.match(r"^/api/sessions/(\d+)/revoke$", path)
        if m_sess:
            sess = self._require_auth(check_csrf=True)
            if not sess:
                return
            target_id = int(m_sess.group(1))
            owner = None if sess["role"] == "admin" else sess["user_id"]
            ok = self.db.revoke_session_by_id(target_id, owner_user_id=owner)
            if not ok:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Session not found."})
                return
            ip, ua = self._client_ip(), self._user_agent()
            self.db.create_alert(
                "SESSION_REVOKED",
                "INFO",
                f"Active session #{target_id} was manually revoked by {sess['username']}.",
                ip,
                ua,
                user_id=sess["user_id"],
                username_attempted=sess["username"],
            )
            self.db.log_audit(
                "SESSION_REVOKED",
                "SUCCESS",
                f"Revoked session #{target_id}.",
                ip,
                ua,
                user_id=sess["user_id"],
                username_attempted=sess["username"],
            )
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/user/change-password":
            self._handle_change_password(body)
            return

        if path == "/api/user/2fa/setup":
            self._handle_2fa_setup()
            return

        if path == "/api/user/2fa/enable":
            self._handle_2fa_enable(body)
            return

        if path == "/api/user/2fa/disable":
            self._handle_2fa_disable(body)
            return

        m_unlock = re.match(r"^/api/admin/users/(\d+)/unlock$", path)
        if m_unlock:
            sess = self._require_auth(check_csrf=True, admin_only=True)
            if not sess:
                return
            uid = int(m_unlock.group(1))
            target = self.db.get_user_by_id(uid)
            if not target:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
                return
            self.db.unlock_user(uid)
            ip, ua = self._client_ip(), self._user_agent()
            self.db.create_alert(
                "ACCOUNT_UNLOCKED",
                "INFO",
                f"Account '{target['username']}' was unlocked by administrator '{sess['username']}'.",
                ip,
                ua,
                user_id=uid,
                username_attempted=target["username"],
            )
            self.db.log_audit(
                "ACCOUNT_UNLOCKED",
                "SUCCESS",
                f"Admin unlocked account '{target['username']}'.",
                ip,
                ua,
                user_id=sess["user_id"],
                username_attempted=target["username"],
            )
            self._send_json(HTTPStatus.OK, {"ok": True, "username": target["username"]})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "API endpoint not found."})

    # ------------------------------------------------------------------
    # Auth handlers
    # ------------------------------------------------------------------
    def _handle_register(self, body: dict[str, Any]) -> None:
        if not self._check_auth_rate_limit("/api/auth/register"):
            return
        ip, ua = self._client_ip(), self._user_agent()
        raw_username = str(body.get("username", ""))
        raw_email = str(body.get("email", ""))
        raw_full_name = str(body.get("full_name", ""))
        password = str(body.get("password", ""))
        confirm_password = str(body.get("confirm_password", password))

        injection = detect_injection_attempt(raw_username, raw_email, raw_full_name)
        if injection:
            self.db.create_alert(
                "INJECTION_BLOCKED",
                "CRITICAL",
                f"Blocked {injection} payload during registration from IP {ip}.",
                ip,
                ua,
                username_attempted=sanitize_text(raw_username, 50),
            )
            self.db.log_audit(
                "INJECTION_ATTEMPT",
                "BLOCKED",
                f"{injection} pattern detected on /api/auth/register.",
                ip,
                ua,
                username_attempted=sanitize_text(raw_username, 50),
            )
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid characters detected in input."})
            return

        username = sanitize_text(raw_username, 30)
        email = sanitize_text(raw_email, 254).lower()
        full_name = sanitize_text(raw_full_name, 80)

        field_errors: dict[str, str] = {}
        ok, msg = validate_full_name(full_name)
        if not ok:
            field_errors["full_name"] = msg
        ok, msg = validate_username(username)
        if not ok:
            field_errors["username"] = msg
        ok, msg = validate_email(email)
        if not ok:
            field_errors["email"] = msg

        pw_eval = evaluate_password(password, username, email)
        if not pw_eval["valid"]:
            field_errors["password"] = pw_eval["errors"][0]
        if password != confirm_password:
            field_errors["confirm_password"] = "Passwords do not match."

        if field_errors:
            self.db.log_audit(
                "REGISTER_REJECTED",
                "FAILED",
                f"Validation failed during registration: {', '.join(field_errors.keys())}.",
                ip,
                ua,
                username_attempted=username,
            )
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {
                    "error": next(iter(field_errors.values())),
                    "field_errors": field_errors,
                    "password_errors": pw_eval["errors"],
                },
            )
            return

        if self.db.user_exists(username, email):
            self.db.log_audit(
                "REGISTER_DUPLICATE",
                "BLOCKED",
                "Registration rejected: account identifier already exists.",
                ip,
                ua,
                username_attempted=username,
            )
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "Unable to complete registration with those details. If you already have an account, please sign in."},
            )
            return

        pw_hash, pw_salt = hash_password(password)
        user = self.db.create_user(username, email, full_name, pw_hash, pw_salt, role="user")
        self.db.log_audit(
            "REGISTER",
            "SUCCESS",
            "Account created with salted scrypt password hash.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=username,
        )
        self.db.create_alert(
            "ACCOUNT_CREATED",
            "INFO",
            f"New user account '{username}' registered successfully from IP {ip}.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=username,
        )

        # Auto sign-in with freshly issued hardened session
        csrf, cookies, sess_info = self._issue_session_cookies(user["id"], ip, ua)
        self.db.record_successful_login(user["id"], ip, ua)
        self._send_json(
            HTTPStatus.CREATED,
            {
                "message": "Account created securely. Welcome to AuthGuard!",
                "user": self.db.sanitize_user(self.db.get_user_by_id(user["id"]) or user),
                "csrf_token": csrf,
                "session": {"id": sess_info["id"], "expires_at": sess_info["expires_at"]},
            },
            cookies=cookies,
        )

    def _handle_login(self, body: dict[str, Any]) -> None:
        if not self._check_auth_rate_limit("/api/auth/login"):
            return
        ip, ua = self._client_ip(), self._user_agent()
        raw_identifier = str(body.get("identifier", ""))
        password = str(body.get("password", ""))

        # Check for SQLi / XSS payloads (defense-in-depth detection + alerting)
        injection = detect_injection_attempt(raw_identifier)
        if injection:
            verify_password(password or "x", _DUMMY_HASH)
            self.db.create_alert(
                "INJECTION_BLOCKED",
                "CRITICAL",
                f"Detected and blocked {injection} payload in login field from IP {ip}.",
                ip,
                ua,
                username_attempted=sanitize_text(raw_identifier, 60),
            )
            self.db.log_audit(
                "INJECTION_ATTEMPT",
                "BLOCKED",
                f"{injection} payload neutralized by validation & parameterized SQL.",
                ip,
                ua,
                username_attempted=sanitize_text(raw_identifier, 60),
            )
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid username/email or password."})
            return

        identifier = sanitize_text(raw_identifier, 254)
        if not identifier or not password:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Please enter both your username/email and password."})
            return

        user = self.db.get_user_by_identifier(identifier)
        if not user:
            # Constant-time mitigation against username enumeration via response timing
            verify_password(password, _DUMMY_HASH)
            self.db.log_audit(
                "LOGIN_FAILED",
                "FAILED",
                "Failed login attempt for unrecognized account identifier.",
                ip,
                ua,
                username_attempted=identifier[:50],
            )
            self.db.create_alert(
                "UNKNOWN_USER_LOGIN",
                "LOW",
                f"Failed sign-in attempt for non-existent identifier '{identifier[:40]}' from IP {ip}.",
                ip,
                ua,
                username_attempted=identifier[:50],
            )
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid username/email or password."})
            return

        # Check account lockout
        remaining_lock = _seconds_until(user.get("locked_until"))
        if remaining_lock > 0:
            self.db.log_audit(
                "LOGIN_LOCKED",
                "LOCKED",
                f"Login rejected: account locked for {remaining_lock} more second(s).",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            self._send_json(
                HTTPStatus.LOCKED,
                {
                    "error": f"Account temporarily locked due to repeated failed attempts. Try again in {max(1, (remaining_lock + 59) // 60)} minute(s).",
                    "locked": True,
                    "retry_after": remaining_lock,
                },
                extra_headers={"Retry-After": str(remaining_lock)},
            )
            return

        if not verify_password(password, user["password_hash"]):
            state = self.db.record_failed_login(user["id"])
            attempts = state["failed_attempts"]
            if state["locked"]:
                self.db.create_alert(
                    "ACCOUNT_LOCKED",
                    "CRITICAL",
                    f"Account '{user['username']}' auto-locked for {config.LOCKOUT_MINUTES} minutes after {attempts} consecutive failed login attempts from IP {ip}.",
                    ip,
                    ua,
                    user_id=user["id"],
                    username_attempted=user["username"],
                )
                self.db.log_audit(
                    "ACCOUNT_LOCKED",
                    "LOCKED",
                    f"Brute-force threshold reached ({attempts}/{config.MAX_FAILED_ATTEMPTS}). Account locked.",
                    ip,
                    ua,
                    user_id=user["id"],
                    username_attempted=user["username"],
                )
                self._send_json(
                    HTTPStatus.LOCKED,
                    {
                        "error": f"Too many failed attempts. Account locked for {config.LOCKOUT_MINUTES} minutes and a security alert has been raised.",
                        "locked": True,
                        "failed_attempts": attempts,
                        "retry_after": config.LOCKOUT_MINUTES * 60,
                    },
                )
                return

            severity = "HIGH" if attempts >= config.WARN_FAILED_ATTEMPTS else "MEDIUM"
            alert_type = "BRUTE_FORCE_WARNING" if attempts >= config.WARN_FAILED_ATTEMPTS else "LOGIN_FAILED"
            remaining = max(0, config.MAX_FAILED_ATTEMPTS - attempts)
            self.db.create_alert(
                alert_type,
                severity,
                f"Failed login attempt #{attempts} for account '{user['username']}' from IP {ip}. ({remaining} attempt(s) left before lockout.)",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            self.db.log_audit(
                "LOGIN_FAILED",
                "FAILED",
                f"Invalid password attempt #{attempts}/{config.MAX_FAILED_ATTEMPTS}.",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "error": "Invalid username/email or password.",
                    "attempts_remaining": remaining if attempts >= config.WARN_FAILED_ATTEMPTS else None,
                },
            )
            return

        # Password matched! If 2FA is enabled, require TOTP challenge step
        if user["totp_enabled"] and user.get("totp_secret"):
            challenge_token = generate_token(24)
            self.db.create_mfa_challenge(user["id"], challenge_token, ip, ua)
            self.db.log_audit(
                "MFA_CHALLENGE_ISSUED",
                "PENDING",
                "Password verified; awaiting 6-digit TOTP 2FA verification.",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            self._send_json(
                HTTPStatus.OK,
                {
                    "mfa_required": True,
                    "challenge_token": challenge_token,
                    "message": "Enter the 6-digit verification code from your authenticator app.",
                    # Local internship demo note: only expose helper hint on localhost? Never expose secret!
                },
            )
            return

        self._complete_login(user, ip, ua, via_mfa=False)

    def _handle_mfa_verify(self, body: dict[str, Any]) -> None:
        if not self._check_auth_rate_limit("/api/auth/2fa/verify"):
            return
        ip, ua = self._client_ip(), self._user_agent()
        challenge_token = str(body.get("challenge_token", ""))
        code = str(body.get("code", "")).strip()

        ch = self.db.get_mfa_challenge(challenge_token)
        if not ch:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "2FA challenge expired or invalid. Please sign in again."})
            return

        user = self.db.get_user_by_id(ch["user_id"])
        if not user or not user.get("totp_secret"):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Unable to verify 2FA challenge."})
            return

        if not verify_totp_code(user["totp_secret"], code):
            attempts = self.db.increment_mfa_attempt(ch["id"])
            self.db.create_alert(
                "MFA_FAILED",
                "HIGH" if attempts >= 3 else "MEDIUM",
                f"Invalid 2FA verification code attempt #{attempts} for '{user['username']}' from IP {ip}.",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            self.db.log_audit(
                "MFA_FAILED",
                "FAILED",
                f"Invalid TOTP code (attempt #{attempts}/5).",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )
            msg = "Too many invalid codes. Please sign in again." if attempts >= 5 else "Invalid 6-digit verification code."
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": msg})
            return

        self.db.consume_mfa_challenge(ch["id"])
        self._complete_login(user, ip, ua, via_mfa=True)

    def _complete_login(self, user: dict[str, Any], ip: str, ua: str, *, via_mfa: bool) -> None:
        prev_ip = user.get("last_login_ip")
        prev_ua = user.get("last_user_agent")

        # Rotate session: revoke any stale session cookie presented during login
        _, old_tok = self._current_session()
        if old_tok:
            self.db.revoke_session_by_token(old_tok)

        self.db.record_successful_login(user["id"], ip, ua)
        csrf, cookies, sess_info = self._issue_session_cookies(user["id"], ip, ua)

        if (prev_ip and prev_ip != ip) or (prev_ua and prev_ua != ua):
            self.db.create_alert(
                "NEW_DEVICE_LOGIN",
                "LOW",
                f"Account '{user['username']}' signed in from a new IP/device ({ip}).",
                ip,
                ua,
                user_id=user["id"],
                username_attempted=user["username"],
            )

        method = "password + TOTP 2FA" if via_mfa else "password (salted scrypt)"
        self.db.log_audit(
            "LOGIN_SUCCESS",
            "SUCCESS",
            f"Authenticated via {method}. Session rotated & hashed.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )

        refreshed = self.db.get_user_by_id(user["id"]) or user
        self._send_json(
            HTTPStatus.OK,
            {
                "mfa_required": False,
                "user": self.db.sanitize_user(refreshed),
                "csrf_token": csrf,
                "session": {"id": sess_info["id"], "expires_at": sess_info["expires_at"]},
            },
            cookies=cookies,
        )

    def _handle_logout(self) -> None:
        sess = self._require_auth(check_csrf=True)
        if not sess:
            return
        _, raw_tok = self._current_session()
        if raw_tok:
            self.db.revoke_session_by_token(raw_tok)
        ip, ua = self._client_ip(), self._user_agent()
        self.db.log_audit(
            "LOGOUT",
            "SUCCESS",
            "User signed out and session token revoked.",
            ip,
            ua,
            user_id=sess["user_id"],
            username_attempted=sess["username"],
        )
        self._send_json(HTTPStatus.OK, {"ok": True}, cookies=self._clear_session_cookies())

    # ------------------------------------------------------------------
    # Account security handlers
    # ------------------------------------------------------------------
    def _handle_change_password(self, body: dict[str, Any]) -> None:
        sess = self._require_auth(check_csrf=True)
        if not sess:
            return
        ip, ua = self._client_ip(), self._user_agent()
        current_pw = str(body.get("current_password", ""))
        new_pw = str(body.get("new_password", ""))
        confirm_pw = str(body.get("confirm_password", new_pw))

        user = self.db.get_user_by_id(sess["user_id"])
        if not user or not verify_password(current_pw, user["password_hash"]):
            self.db.create_alert(
                "PASSWORD_CHANGE_FAILED",
                "MEDIUM",
                f"Failed password change attempt (wrong current password) for '{sess['username']}'.",
                ip,
                ua,
                user_id=sess["user_id"],
                username_attempted=sess["username"],
            )
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Current password is incorrect."})
            return

        if new_pw == current_pw:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "New password must be different from your current password."})
            return

        pw_eval = evaluate_password(new_pw, user["username"], user["email"])
        if not pw_eval["valid"]:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": pw_eval["errors"][0], "errors": pw_eval["errors"]})
            return

        if new_pw != confirm_pw:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "New passwords do not match."})
            return

        pw_hash, pw_salt = hash_password(new_pw)
        self.db.update_password(user["id"], pw_hash, pw_salt)
        revoked = self.db.revoke_other_sessions(user["id"], sess["id"])
        self.db.create_alert(
            "PASSWORD_CHANGED",
            "INFO",
            f"Password updated for '{user['username']}'. {revoked} other session(s) revoked.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self.db.log_audit(
            "PASSWORD_CHANGED",
            "SUCCESS",
            f"Password re-hashed with fresh salt; revoked {revoked} other session(s).",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self._send_json(HTTPStatus.OK, {"ok": True, "revoked_sessions": revoked})

    def _handle_2fa_setup(self) -> None:
        sess = self._require_auth(check_csrf=True)
        if not sess:
            return
        user = self.db.get_user_by_id(sess["user_id"])
        if not user:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "User not found."})
            return
        secret = generate_totp_secret()
        self.db.set_pending_totp_secret(user["id"], secret)
        uri = build_otpauth_uri(secret, user["email"])
        # Return live demo code only for the authenticated owner enrolling right now
        self._send_json(
            HTTPStatus.OK,
            {
                "secret": secret,
                "otpauth_uri": uri,
                "issuer": config.TOTP_ISSUER,
                "period": config.TOTP_PERIOD,
                "demo_current_code": generate_totp_code(secret),
            },
        )

    def _handle_2fa_enable(self, body: dict[str, Any]) -> None:
        sess = self._require_auth(check_csrf=True)
        if not sess:
            return
        user = self.db.get_user_by_id(sess["user_id"])
        if not user or not user.get("totp_pending_secret"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "No pending 2FA setup found. Start setup first."})
            return
        code = str(body.get("code", "")).strip()
        if not verify_totp_code(user["totp_pending_secret"], code):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid 6-digit authenticator code. Please try again."})
            return
        self.db.enable_totp(user["id"], user["totp_pending_secret"])
        ip, ua = self._client_ip(), self._user_agent()
        self.db.create_alert(
            "MFA_ENABLED",
            "INFO",
            f"Two-factor authentication (TOTP) enabled for '{user['username']}'.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self.db.log_audit(
            "MFA_ENABLED",
            "SUCCESS",
            "TOTP RFC 6238 two-factor authentication enabled.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self._send_json(HTTPStatus.OK, {"ok": True, "totp_enabled": True})

    def _handle_2fa_disable(self, body: dict[str, Any]) -> None:
        sess = self._require_auth(check_csrf=True)
        if not sess:
            return
        password = str(body.get("password", ""))
        user = self.db.get_user_by_id(sess["user_id"])
        if not user or not verify_password(password, user["password_hash"]):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Password confirmation failed."})
            return
        self.db.disable_totp(user["id"])
        ip, ua = self._client_ip(), self._user_agent()
        self.db.create_alert(
            "MFA_DISABLED",
            "MEDIUM",
            f"Two-factor authentication (TOTP) was disabled for '{user['username']}'.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self.db.log_audit(
            "MFA_DISABLED",
            "WARNING",
            "User disabled TOTP two-factor authentication.",
            ip,
            ua,
            user_id=user["id"],
            username_attempted=user["username"],
        )
        self._send_json(HTTPStatus.OK, {"ok": True, "totp_enabled": False})

    # ------------------------------------------------------------------
    # Static file serving (safe against path traversal)
    # ------------------------------------------------------------------
    def _serve_static(self, req_path: str) -> None:
        static_root = config.STATIC_DIR.resolve()
        rel = "index.html" if req_path in ("/", "") else req_path.lstrip("/")
        try:
            target = (static_root / rel).resolve()
            target.relative_to(static_root)
        except Exception:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Access denied."})
            return

        if not target.exists() or not target.is_file():
            # SPA fallback to index.html for extension-less routes
            if "." not in Path(rel).name:
                target = static_root / "index.html"
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Resource not found."})
                return

        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type == "application/javascript":
            content_type += "; charset=utf-8"

        raw = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self._apply_security_headers(is_api=False)
        self.end_headers()
        self.wfile.write(raw)


def create_server(
    host: str = config.HOST,
    port: int = config.PORT,
    db: Database | None = None,
    quiet: bool = False,
) -> ThreadingHTTPServer:
    """Create and configure an AuthGuard ThreadingHTTPServer instance."""
    server = ThreadingHTTPServer((host, port), AuthGuardHandler)
    server.db = db or Database()  # type: ignore[attr-defined]
    server.quiet = quiet  # type: ignore[attr-defined]
    return server
