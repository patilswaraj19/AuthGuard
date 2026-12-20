"""SQLite persistence layer for AuthGuard using strictly parameterized queries."""

from __future__ import annotations

import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from . import config
from .alerts import dispatch_alert_notification, utc_now_iso
from .security import hash_password, hash_token, mask_hash_preview

_db_lock = threading.RLock()


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None


def _iso_after(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Database:
    """Thread-safe SQLite database wrapper with full authentication security tables."""

    def __init__(self, db_path=None):
        self.db_path = str(db_path or config.DB_PATH)
        config.DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        if config.SEED_DEMO_DATA:
            self._seed_demo_if_empty()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        return conn

    def _init_schema(self) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                        full_name TEXT NOT NULL,
                        password_hash TEXT NOT NULL,
                        password_salt TEXT NOT NULL,
                        role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
                        totp_secret TEXT,
                        totp_pending_secret TEXT,
                        totp_enabled INTEGER NOT NULL DEFAULT 0,
                        failed_attempts INTEGER NOT NULL DEFAULT 0,
                        locked_until TEXT,
                        last_login_at TEXT,
                        last_login_ip TEXT,
                        last_user_agent TEXT,
                        password_changed_at TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS sessions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        token_hash TEXT NOT NULL UNIQUE,
                        csrf_token_hash TEXT NOT NULL,
                        user_id INTEGER NOT NULL,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        last_active_at TEXT NOT NULL,
                        expires_at TEXT NOT NULL,
                        is_revoked INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                    );

                    CREATE TABLE IF NOT EXISTS mfa_challenges (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        token_hash TEXT NOT NULL UNIQUE,
                        user_id INTEGER NOT NULL,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0,
                        expires_at TEXT NOT NULL,
                        consumed INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                    );

                    CREATE TABLE IF NOT EXISTS security_alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        username_attempted TEXT,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL CHECK(severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                        message TEXT NOT NULL,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        is_read INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_logs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        username_attempted TEXT,
                        event_type TEXT NOT NULL,
                        status TEXT NOT NULL,
                        details TEXT NOT NULL,
                        ip_address TEXT NOT NULL,
                        user_agent TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
                    );

                    CREATE TABLE IF NOT EXISTS rate_limits (
                        key TEXT PRIMARY KEY,
                        window_start REAL NOT NULL,
                        attempt_count INTEGER NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
                    CREATE INDEX IF NOT EXISTS idx_alerts_created ON security_alerts(created_at DESC);
                    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def _seed_demo_if_empty(self) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                if count > 0:
                    return
                now = utc_now_iso()
                admin_hash, admin_salt = hash_password("Admin@Guard2026!")
                user_hash, user_salt = hash_password("Swaraj@Sec2026!")

                conn.execute(
                    """
                    INSERT INTO users (username, email, full_name, password_hash, password_salt, role,
                                       totp_enabled, last_login_at, last_login_ip, last_user_agent,
                                       password_changed_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                    """,
                    (
                        "admin",
                        "admin@authguard.local",
                        "Security Administrator",
                        admin_hash,
                        admin_salt,
                        "admin",
                        _iso_after(timedelta(minutes=-42)),
                        "127.0.0.1",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0",
                        now,
                        _iso_after(timedelta(days=-14)),
                    ),
                )
                admin_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

                conn.execute(
                    """
                    INSERT INTO users (username, email, full_name, password_hash, password_salt, role,
                                       totp_enabled, last_login_at, last_login_ip,
                                       last_user_agent, password_changed_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)
                    """,
                    (
                        "swaraj",
                        "swaraj@authguard.local",
                        "Swaraj Kulkarni",
                        user_hash,
                        user_salt,
                        "user",
                        _iso_after(timedelta(hours=-3)),
                        "192.168.1.44",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edge/131.0",
                        now,
                        _iso_after(timedelta(days=-7)),
                    ),
                )
                user_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

                sample_logs = [
                    (admin_id, "admin", "SYSTEM_INIT", "SUCCESS", "AuthGuard database schema initialized with salted scrypt KDF.", "127.0.0.1", "AuthGuard-Daemon/1.0", _iso_after(timedelta(hours=-12))),
                    (user_id, "swaraj", "REGISTER", "SUCCESS", "New account registered after passing password policy validation.", "192.168.1.44", "Mozilla/5.0 Edge/131.0", _iso_after(timedelta(hours=-10))),
                    (user_id, "swaraj", "MFA_ENABLED", "SUCCESS", "TOTP two-factor authentication enrolled and verified.", "192.168.1.44", "Mozilla/5.0 Edge/131.0", _iso_after(timedelta(hours=-9, minutes=-30))),
                    (None, "unknown_bot", "LOGIN_FAILED", "BLOCKED", "Failed login attempt #1 — invalid credentials.", "203.0.113.45", "python-requests/2.32.3", _iso_after(timedelta(hours=-4))),
                    (None, "admin", "LOGIN_FAILED", "BLOCKED", "Multiple invalid password attempts detected from external IP.", "198.51.100.22", "curl/8.7.1", _iso_after(timedelta(hours=-2, minutes=-15))),
                    (None, "' OR '1'='1", "INJECTION_ATTEMPT", "BLOCKED", "SQL Injection pattern neutralized by input validation and parameterized SQL.", "198.51.100.78", "Mozilla/5.0 Scanner/1.0", _iso_after(timedelta(hours=-1, minutes=-40))),
                    (user_id, "swaraj", "LOGIN_SUCCESS", "SUCCESS", "Authenticated via password + TOTP 2FA verification.", "192.168.1.44", "Mozilla/5.0 Edge/131.0", _iso_after(timedelta(hours=-1, minutes=-5))),
                    (admin_id, "admin", "LOGIN_SUCCESS", "SUCCESS", "Administrator session issued (SHA-256 hashed session token).", "127.0.0.1", "Mozilla/5.0 Chrome/131.0", _iso_after(timedelta(minutes=-42))),
                ]
                conn.executemany(
                    """
                    INSERT INTO audit_logs (user_id, username_attempted, event_type, status, details,
                                            ip_address, user_agent, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    sample_logs,
                )

                sample_alerts = [
                    (None, "admin", "BRUTE_FORCE_WARNING", "HIGH", "3 consecutive failed login attempts targeted account 'admin' from 198.51.100.22.", "198.51.100.22", "curl/8.7.1", 0, _iso_after(timedelta(hours=-2, minutes=-14))),
                    (None, "' OR '1'='1", "INJECTION_BLOCKED", "CRITICAL", "Detected and blocked SQL Injection payload during login validation.", "198.51.100.78", "Mozilla/5.0 Scanner/1.0", 0, _iso_after(timedelta(hours=-1, minutes=-40))),
                    (None, "unknown_bot", "SUSPICIOUS_CLIENT", "MEDIUM", "Automated HTTP client attempted authentication against non-existent user 'unknown_bot'.", "203.0.113.45", "python-requests/2.32.3", 0, _iso_after(timedelta(hours=-4))),
                    (user_id, "swaraj", "NEW_DEVICE_LOGIN", "LOW", "Successful sign-in from IP 192.168.1.44 with 2FA verification enabled.", "192.168.1.44", "Mozilla/5.0 Edge/131.0", 1, _iso_after(timedelta(hours=-1, minutes=-5))),
                    (user_id, "swaraj", "MFA_ENABLED", "INFO", "Two-factor authentication (TOTP RFC 6238) activated for account 'swaraj'.", "192.168.1.44", "Mozilla/5.0 Edge/131.0", 1, _iso_after(timedelta(hours=-9, minutes=-30))),
                ]
                conn.executemany(
                    """
                    INSERT INTO security_alerts (user_id, username_attempted, alert_type, severity,
                                                 message, ip_address, user_agent, is_read, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    sample_alerts,
                )
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------
    def get_user_by_identifier(self, identifier: str) -> dict[str, Any] | None:
        ident = identifier.strip()
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1",
                    (ident, ident),
                ).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM users WHERE id = ? LIMIT 1", (user_id,)).fetchone()
                return dict(row) if row else None
            finally:
                conn.close()

    def user_exists(self, username: str, email: str) -> bool:
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT 1 FROM users WHERE username = ? OR email = ? LIMIT 1",
                    (username.strip(), email.strip()),
                ).fetchone()
                return row is not None
            finally:
                conn.close()

    def create_user(
        self,
        username: str,
        email: str,
        full_name: str,
        password_hash: str,
        password_salt: str,
        role: str = "user",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO users (username, email, full_name, password_hash, password_salt, role,
                                       password_changed_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (username.strip(), email.strip().lower(), full_name.strip(), password_hash, password_salt, role, now, now),
                )
                conn.commit()
                user_id = cur.lastrowid
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                return dict(row)
            finally:
                conn.close()

    def sanitize_user(self, user: dict[str, Any]) -> dict[str, Any]:
        """Return safe user profile dict (never exposing password hashes or TOTP secrets)."""
        locked_until = _parse_iso(user.get("locked_until"))
        is_locked = bool(locked_until and locked_until > datetime.now(timezone.utc))
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "totp_enabled": bool(user["totp_enabled"]),
            "failed_attempts": user["failed_attempts"],
            "is_locked": is_locked,
            "locked_until": user["locked_until"] if is_locked else None,
            "last_login_at": user["last_login_at"],
            "last_login_ip": user["last_login_ip"],
            "password_changed_at": user["password_changed_at"],
            "created_at": user["created_at"],
        }

    def record_failed_login(self, user_id: int) -> dict[str, Any]:
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT failed_attempts, locked_until FROM users WHERE id = ?", (user_id,)).fetchone()
                if not row:
                    return {"failed_attempts": 0, "locked": False, "locked_until": None}
                attempts = int(row["failed_attempts"]) + 1
                locked = False
                locked_until = row["locked_until"]
                if attempts >= config.MAX_FAILED_ATTEMPTS:
                    locked = True
                    locked_until = _iso_after(timedelta(minutes=config.LOCKOUT_MINUTES))
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
                    (attempts, locked_until, user_id),
                )
                conn.commit()
                return {"failed_attempts": attempts, "locked": locked, "locked_until": locked_until}
            finally:
                conn.close()

    def record_successful_login(self, user_id: int, ip_address: str, user_agent: str) -> None:
        now = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    UPDATE users
                    SET failed_attempts = 0, locked_until = NULL,
                        last_login_at = ?, last_login_ip = ?, last_user_agent = ?
                    WHERE id = ?
                    """,
                    (now, ip_address, user_agent[:250], user_id),
                )
                conn.commit()
            finally:
                conn.close()

    def unlock_user(self, user_id: int) -> bool:
        with _db_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
                    (user_id,),
                )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def update_password(self, user_id: int, password_hash: str, password_salt: str) -> None:
        now = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    UPDATE users
                    SET password_hash = ?, password_salt = ?, password_changed_at = ?,
                        failed_attempts = 0, locked_until = NULL
                    WHERE id = ?
                    """,
                    (password_hash, password_salt, now, user_id),
                )
                conn.commit()
            finally:
                conn.close()

    def set_pending_totp_secret(self, user_id: int, secret: str) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE users SET totp_pending_secret = ? WHERE id = ?", (secret, user_id))
                conn.commit()
            finally:
                conn.close()

    def enable_totp(self, user_id: int, secret: str) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE users SET totp_secret = ?, totp_pending_secret = NULL, totp_enabled = 1 WHERE id = ?",
                    (secret, user_id),
                )
                conn.commit()
            finally:
                conn.close()

    def disable_totp(self, user_id: int) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE users SET totp_secret = NULL, totp_pending_secret = NULL, totp_enabled = 0 WHERE id = ?",
                    (user_id,),
                )
                conn.commit()
            finally:
                conn.close()

    def list_users_for_admin(self) -> list[dict[str, Any]]:
        now_dt = datetime.now(timezone.utc)
        with _db_lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
                result = []
                for row in rows:
                    u = dict(row)
                    locked_until = _parse_iso(u.get("locked_until"))
                    is_locked = bool(locked_until and locked_until > now_dt)
                    result.append(
                        {
                            "id": u["id"],
                            "username": u["username"],
                            "email": u["email"],
                            "full_name": u["full_name"],
                            "role": u["role"],
                            "totp_enabled": bool(u["totp_enabled"]),
                            "failed_attempts": u["failed_attempts"],
                            "is_locked": is_locked,
                            "locked_until": u["locked_until"] if is_locked else None,
                            "password_hash_preview": mask_hash_preview(u["password_hash"]),
                            "salt_preview": f"{u['password_salt'][:12]}... ({len(u['password_salt'])} b64)",
                            "last_login_at": u["last_login_at"],
                            "last_login_ip": u["last_login_ip"],
                            "created_at": u["created_at"],
                        }
                    )
                return result
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------
    def create_session(
        self,
        user_id: int,
        raw_session_token: str,
        raw_csrf_token: str,
        ip_address: str,
        user_agent: str,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        expires_at = _iso_after(timedelta(hours=config.SESSION_TTL_HOURS))
        with _db_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO sessions (token_hash, csrf_token_hash, user_id, ip_address, user_agent,
                                          created_at, last_active_at, expires_at, is_revoked)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        hash_token(raw_session_token),
                        hash_token(raw_csrf_token),
                        user_id,
                        ip_address,
                        user_agent[:250],
                        now,
                        now,
                        expires_at,
                    ),
                )
                conn.commit()
                return {"id": cur.lastrowid, "expires_at": expires_at}
            finally:
                conn.close()

    def get_valid_session(self, raw_session_token: str) -> dict[str, Any] | None:
        if not raw_session_token:
            return None
        token_h = hash_token(raw_session_token)
        now_dt = datetime.now(timezone.utc)
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    """
                    SELECT s.*, u.username, u.email, u.full_name, u.role, u.totp_enabled,
                           u.failed_attempts, u.locked_until, u.last_login_at, u.last_login_ip,
                           u.password_changed_at, u.created_at AS user_created_at
                    FROM sessions s
                    JOIN users u ON u.id = s.user_id
                    WHERE s.token_hash = ? AND s.is_revoked = 0
                    LIMIT 1
                    """,
                    (token_h,),
                ).fetchone()
                if not row:
                    return None
                sess = dict(row)
                exp_dt = _parse_iso(sess["expires_at"])
                idle_dt = _parse_iso(sess["last_active_at"])
                if not exp_dt or exp_dt <= now_dt:
                    conn.execute("UPDATE sessions SET is_revoked = 1 WHERE id = ?", (sess["id"],))
                    conn.commit()
                    return None
                if idle_dt and (now_dt - idle_dt) > timedelta(minutes=config.SESSION_IDLE_MINUTES):
                    conn.execute("UPDATE sessions SET is_revoked = 1 WHERE id = ?", (sess["id"],))
                    conn.commit()
                    return None
                conn.execute(
                    "UPDATE sessions SET last_active_at = ? WHERE id = ?",
                    (utc_now_iso(), sess["id"]),
                )
                conn.commit()
                return sess
            finally:
                conn.close()

    def revoke_session_by_token(self, raw_session_token: str) -> None:
        if not raw_session_token:
            return
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE sessions SET is_revoked = 1 WHERE token_hash = ?",
                    (hash_token(raw_session_token),),
                )
                conn.commit()
            finally:
                conn.close()

    def revoke_session_by_id(self, session_id: int, owner_user_id: int | None = None) -> bool:
        with _db_lock:
            conn = self._connect()
            try:
                if owner_user_id is None:
                    cur = conn.execute("UPDATE sessions SET is_revoked = 1 WHERE id = ?", (session_id,))
                else:
                    cur = conn.execute(
                        "UPDATE sessions SET is_revoked = 1 WHERE id = ? AND user_id = ?",
                        (session_id, owner_user_id),
                    )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def revoke_other_sessions(self, user_id: int, keep_session_id: int) -> int:
        with _db_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    "UPDATE sessions SET is_revoked = 1 WHERE user_id = ? AND id != ? AND is_revoked = 0",
                    (user_id, keep_session_id),
                )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def list_active_sessions(self, user_id: int | None = None, current_session_id: int | None = None) -> list[dict[str, Any]]:
        now_iso = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                if user_id is None:
                    rows = conn.execute(
                        """
                        SELECT s.id, s.token_hash, s.user_id, u.username, u.role, s.ip_address,
                               s.user_agent, s.created_at, s.last_active_at, s.expires_at
                        FROM sessions s
                        JOIN users u ON u.id = s.user_id
                        WHERE s.is_revoked = 0 AND s.expires_at > ?
                        ORDER BY s.last_active_at DESC
                        """,
                        (now_iso,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT s.id, s.token_hash, s.user_id, u.username, u.role, s.ip_address,
                               s.user_agent, s.created_at, s.last_active_at, s.expires_at
                        FROM sessions s
                        JOIN users u ON u.id = s.user_id
                        WHERE s.user_id = ? AND s.is_revoked = 0 AND s.expires_at > ?
                        ORDER BY s.last_active_at DESC
                        """,
                        (user_id, now_iso),
                    ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "token_hash_preview": f"sha256:{r['token_hash'][:16]}...{r['token_hash'][-8:]}",
                        "user_id": r["user_id"],
                        "username": r["username"],
                        "role": r["role"],
                        "ip_address": r["ip_address"],
                        "user_agent": r["user_agent"],
                        "created_at": r["created_at"],
                        "last_active_at": r["last_active_at"],
                        "expires_at": r["expires_at"],
                        "is_current": r["id"] == current_session_id,
                    }
                    for r in rows
                ]
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # MFA Login Challenges
    # ------------------------------------------------------------------
    def create_mfa_challenge(self, user_id: int, raw_token: str, ip_address: str, user_agent: str) -> str:
        expires_at = _iso_after(timedelta(minutes=config.MFA_CHALLENGE_TTL_MINUTES))
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO mfa_challenges (token_hash, user_id, ip_address, user_agent, expires_at, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (hash_token(raw_token), user_id, ip_address, user_agent[:250], expires_at, utc_now_iso()),
                )
                conn.commit()
                return expires_at
            finally:
                conn.close()

    def get_mfa_challenge(self, raw_token: str) -> dict[str, Any] | None:
        if not raw_token:
            return None
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT * FROM mfa_challenges WHERE token_hash = ? AND consumed = 0 LIMIT 1",
                    (hash_token(raw_token),),
                ).fetchone()
                if not row:
                    return None
                ch = dict(row)
                exp_dt = _parse_iso(ch["expires_at"])
                if not exp_dt or exp_dt <= datetime.now(timezone.utc):
                    conn.execute("UPDATE mfa_challenges SET consumed = 1 WHERE id = ?", (ch["id"],))
                    conn.commit()
                    return None
                return ch
            finally:
                conn.close()

    def increment_mfa_attempt(self, challenge_id: int) -> int:
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT attempts FROM mfa_challenges WHERE id = ?", (challenge_id,)).fetchone()
                attempts = (int(row["attempts"]) if row else 0) + 1
                consumed = 1 if attempts >= 5 else 0
                conn.execute(
                    "UPDATE mfa_challenges SET attempts = ?, consumed = ? WHERE id = ?",
                    (attempts, consumed, challenge_id),
                )
                conn.commit()
                return attempts
            finally:
                conn.close()

    def consume_mfa_challenge(self, challenge_id: int) -> None:
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute("UPDATE mfa_challenges SET consumed = 1 WHERE id = ?", (challenge_id,))
                conn.commit()
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Rate Limiting
    # ------------------------------------------------------------------
    def check_rate_limit(
        self,
        key: str,
        max_requests: int | None = None,
        window_seconds: int | None = None,
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        if max_requests is None:
            max_requests = config.RATE_LIMIT_MAX_AUTH_REQUESTS
        if window_seconds is None:
            window_seconds = config.RATE_LIMIT_WINDOW_SECONDS
        now = time.time()
        with _db_lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT window_start, attempt_count FROM rate_limits WHERE key = ?",
                    (key,),
                ).fetchone()
                if not row or (now - float(row["window_start"])) >= window_seconds:
                    conn.execute(
                        "INSERT OR REPLACE INTO rate_limits (key, window_start, attempt_count) VALUES (?, ?, 1)",
                        (key, now),
                    )
                    conn.commit()
                    return True, 0
                count = int(row["attempt_count"]) + 1
                if count > max_requests:
                    retry_after = max(1, int(window_seconds - (now - float(row["window_start"]))))
                    return False, retry_after
                conn.execute(
                    "UPDATE rate_limits SET attempt_count = ? WHERE key = ?",
                    (count, key),
                )
                conn.commit()
                return True, 0
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Alerts & Audit Logs
    # ------------------------------------------------------------------
    def create_alert(
        self,
        alert_type: str,
        severity: str,
        message: str,
        ip_address: str,
        user_agent: str,
        user_id: int | None = None,
        username_attempted: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO security_alerts (user_id, username_attempted, alert_type, severity,
                                                 message, ip_address, user_agent, is_read, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (user_id, username_attempted, alert_type, severity, message, ip_address, user_agent[:250], now),
                )
                conn.commit()
                alert = {
                    "id": cur.lastrowid,
                    "user_id": user_id,
                    "username_attempted": username_attempted,
                    "alert_type": alert_type,
                    "severity": severity,
                    "message": message,
                    "ip_address": ip_address,
                    "user_agent": user_agent[:250],
                    "is_read": False,
                    "created_at": now,
                }
            finally:
                conn.close()
        dispatch_alert_notification(alert)
        return alert

    def log_audit(
        self,
        event_type: str,
        status: str,
        details: str,
        ip_address: str,
        user_agent: str,
        user_id: int | None = None,
        username_attempted: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO audit_logs (user_id, username_attempted, event_type, status,
                                            details, ip_address, user_agent, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user_id, username_attempted, event_type, status, details, ip_address, user_agent[:250], now),
                )
                conn.commit()
            finally:
                conn.close()

    def list_alerts(
        self,
        user_id: int | None = None,
        severity: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses = []
        params: list[Any] = []
        if user_id is not None:
            clauses.append("user_id = ?")
            params.append(user_id)
        if severity and severity in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            clauses.append("severity = ?")
            params.append(severity)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 200)))
        with _db_lock:
            conn = self._connect()
            try:
                rows = conn.execute(
                    f"SELECT * FROM security_alerts {where} ORDER BY id DESC LIMIT ?",
                    tuple(params),
                ).fetchall()
                return [{**dict(r), "is_read": bool(r["is_read"])} for r in rows]
            finally:
                conn.close()

    def mark_alert_read(self, alert_id: int, user_id: int | None = None) -> bool:
        with _db_lock:
            conn = self._connect()
            try:
                if user_id is None:
                    cur = conn.execute("UPDATE security_alerts SET is_read = 1 WHERE id = ?", (alert_id,))
                else:
                    cur = conn.execute(
                        "UPDATE security_alerts SET is_read = 1 WHERE id = ? AND user_id = ?",
                        (alert_id, user_id),
                    )
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def mark_all_alerts_read(self, user_id: int | None = None) -> int:
        with _db_lock:
            conn = self._connect()
            try:
                if user_id is None:
                    cur = conn.execute("UPDATE security_alerts SET is_read = 1 WHERE is_read = 0")
                else:
                    cur = conn.execute(
                        "UPDATE security_alerts SET is_read = 1 WHERE user_id = ? AND is_read = 0",
                        (user_id,),
                    )
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def list_audit_logs(self, user_id: int | None = None, limit: int = 80) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 250))
        with _db_lock:
            conn = self._connect()
            try:
                if user_id is None:
                    rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM audit_logs WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                        (user_id, limit),
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                conn.close()

    def get_dashboard_summary(self, user_id: int, is_admin: bool) -> dict[str, Any]:
        now_iso = utc_now_iso()
        with _db_lock:
            conn = self._connect()
            try:
                user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                total_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                locked_users = conn.execute(
                    "SELECT COUNT(*) FROM users WHERE locked_until IS NOT NULL AND locked_until > ?",
                    (now_iso,),
                ).fetchone()[0]
                mfa_users = conn.execute("SELECT COUNT(*) FROM users WHERE totp_enabled = 1").fetchone()[0]
                active_sessions = conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE is_revoked = 0 AND expires_at > ?",
                    (now_iso,),
                ).fetchone()[0]

                if is_admin:
                    unread_alerts = conn.execute(
                        "SELECT COUNT(*) FROM security_alerts WHERE is_read = 0"
                    ).fetchone()[0]
                    high_alerts = conn.execute(
                        "SELECT COUNT(*) FROM security_alerts WHERE severity IN ('HIGH', 'CRITICAL')"
                    ).fetchone()[0]
                    blocked_events = conn.execute(
                        "SELECT COUNT(*) FROM audit_logs WHERE status IN ('BLOCKED', 'FAILED', 'LOCKED')"
                    ).fetchone()[0]
                    total_events = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
                else:
                    unread_alerts = conn.execute(
                        "SELECT COUNT(*) FROM security_alerts WHERE user_id = ? AND is_read = 0",
                        (user_id,),
                    ).fetchone()[0]
                    high_alerts = conn.execute(
                        "SELECT COUNT(*) FROM security_alerts WHERE user_id = ? AND severity IN ('HIGH', 'CRITICAL')",
                        (user_id,),
                    ).fetchone()[0]
                    blocked_events = conn.execute(
                        "SELECT COUNT(*) FROM audit_logs WHERE user_id = ? AND status IN ('BLOCKED', 'FAILED', 'LOCKED')",
                        (user_id,),
                    ).fetchone()[0]
                    total_events = conn.execute(
                        "SELECT COUNT(*) FROM audit_logs WHERE user_id = ?",
                        (user_id,),
                    ).fetchone()[0]

                my_sessions = conn.execute(
                    "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND is_revoked = 0 AND expires_at > ?",
                    (user_id, now_iso),
                ).fetchone()[0]

                # Calculate personal security posture score (0 - 100)
                score = 45  # Base score: salted scrypt hash + validation + lockout + rate limit
                recommendations = []
                if user_row and user_row["totp_enabled"]:
                    score += 35
                else:
                    recommendations.append(
                        {
                            "priority": "HIGH",
                            "title": "Enable Two-Factor Authentication (TOTP)",
                            "description": "Add a time-based 6-digit authenticator code to block unauthorized access even if your password leaks.",
                            "action": "Open 2FA Setup",
                        }
                    )
                if user_row and user_row["failed_attempts"] == 0:
                    score += 10
                else:
                    recommendations.append(
                        {
                            "priority": "MEDIUM",
                            "title": "Review Recent Failed Login Attempts",
                            "description": "Unusual failed login attempts were recorded on your account. Inspect your Security Alerts feed.",
                            "action": "View Alerts",
                        }
                    )
                if my_sessions <= 2:
                    score += 10
                else:
                    recommendations.append(
                        {
                            "priority": "LOW",
                            "title": "Revoke Unused Active Sessions",
                            "description": f"You currently have {my_sessions} active sessions. Terminate devices you no longer use.",
                            "action": "Manage Sessions",
                        }
                    )
                recommendations.append(
                    {
                        "priority": "INFO",
                        "title": "Follow OWASP Authentication Best Practices",
                        "description": "Use a password manager with unique 14+ character passphrases per service and avoid reusing credentials.",
                        "action": "Learn More",
                    }
                )

                return {
                    "total_users": total_users,
                    "locked_users": locked_users,
                    "mfa_users": mfa_users,
                    "active_sessions": active_sessions if is_admin else my_sessions,
                    "my_active_sessions": my_sessions,
                    "unread_alerts": unread_alerts,
                    "high_alerts": high_alerts,
                    "blocked_events": blocked_events,
                    "total_events": total_events,
                    "posture_score": min(100, score),
                    "recommendations": recommendations,
                    "policy": {
                        "kdf": f"scrypt (N={config.SCRYPT_N}, r={config.SCRYPT_R}, p={config.SCRYPT_P})",
                        "salt_bytes": config.SALT_BYTES,
                        "min_password_length": config.MIN_PASSWORD_LENGTH,
                        "max_failed_attempts": config.MAX_FAILED_ATTEMPTS,
                        "lockout_minutes": config.LOCKOUT_MINUTES,
                        "rate_limit": f"{config.RATE_LIMIT_MAX_AUTH_REQUESTS} req / {config.RATE_LIMIT_WINDOW_SECONDS}s",
                        "session_ttl_hours": config.SESSION_TTL_HOURS,
                        "session_idle_minutes": config.SESSION_IDLE_MINUTES,
                    },
                }
            finally:
                conn.close()

    def get_db_inspector(self) -> dict[str, Any]:
        """Return safe read-only table metrics and preview rows for Admin Backend Proof."""
        with _db_lock:
            conn = self._connect()
            try:
                tables = ["users", "sessions", "security_alerts", "audit_logs", "rate_limits"]
                counts = {
                    t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                    for t in tables
                }
                return {
                    "engine": "SQLite 3 (WAL mode, parameterized queries)",
                    "db_file": config.DB_PATH.name,
                    "table_counts": counts,
                    "users_preview": self.list_users_for_admin(),
                    "sessions_preview": self.list_active_sessions(),
                    "recent_alerts_count": counts["security_alerts"],
                    "recent_audit_count": counts["audit_logs"],
                }
            finally:
                conn.close()
