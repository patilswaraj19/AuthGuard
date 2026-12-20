"""Core cryptographic, validation, password-policy, and TOTP utilities."""

from __future__ import annotations

import base64
import hashlib
import hmac
import math
import re
import secrets
import struct
import time
from typing import Any
from urllib.parse import quote

from . import config

# Curated list of frequently breached / weak passwords (lowercase comparison)
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "password",
        "password1",
        "password123",
        "password1234",
        "password@123",
        "passw0rd",
        "p@ssword",
        "p@ssw0rd",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "123456789a",
        "qwerty",
        "qwerty123",
        "qwerty@123",
        "qwertyuiop",
        "admin",
        "admin123",
        "admin@123",
        "administrator",
        "welcome",
        "welcome123",
        "welcome@123",
        "letmein",
        "letmein123",
        "iloveyou",
        "sunshine",
        "princess",
        "football",
        "monkey",
        "dragon",
        "master",
        "login123",
        "changeme",
        "changeme123",
        "test1234",
        "testing123",
        "demo1234",
        "secret123",
        "supersecret",
        "abc12345",
        "india123",
        "india@123",
        "cyber123",
        "security123",
        "zaq12wsx",
        "xsw23edc",
        "trustno1",
        "starwars",
        "batman123",
        "shadow123",
        "ashley123",
        "michael123",
        "mustang123",
        "baseball123",
        "11111111",
        "00000000",
        "9876543210",
        "a1b2c3d4e5",
    }
)

USERNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,29}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,189}\.[A-Za-z]{2,24}$")
TOTP_CODE_RE = re.compile(r"^\d{6}$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# Suspicious injection indicators used strictly for alert detection (queries are ALWAYS parameterized)
SQLI_PATTERN = re.compile(
    r"(\b(union\s+select|select\s+.+\s+from|drop\s+table|insert\s+into|delete\s+from|update\s+.+\s+set)\b"
    r"|(--|/\*|\*/|;\s*(drop|select|delete|update)|'\s*or\s*'?\d+'?\s*=\s*'?\d+))",
    re.IGNORECASE,
)
XSS_PATTERN = re.compile(
    r"(<\s*script\b|javascript:|on(error|load|click|mouseover)\s*=|<\s*iframe\b|<\s*img\b[^>]*onerror)",
    re.IGNORECASE,
)


def sanitize_text(value: str | None, max_len: int = 200) -> str:
    """Strip control characters and trim whitespace to a safe maximum length."""
    if not isinstance(value, str):
        return ""
    cleaned = CONTROL_CHAR_RE.sub("", value).strip()
    return cleaned[:max_len]


def detect_injection_attempt(*values: str) -> str | None:
    """Return 'SQLi' or 'XSS' if an input carries classic attack payloads (for security alerting)."""
    for raw in values:
        if not isinstance(raw, str):
            continue
        if SQLI_PATTERN.search(raw):
            return "SQL Injection"
        if XSS_PATTERN.search(raw):
            return "Cross-Site Scripting (XSS)"
    return None


def validate_username(username: str) -> tuple[bool, str]:
    """Validate username format."""
    if not isinstance(username, str):
        return False, "Username must be a text value."
    u = username.strip()
    if len(u) < 3 or len(u) > 30:
        return False, "Username must be between 3 and 30 characters."
    if not USERNAME_RE.match(u):
        return False, "Username may only contain letters, digits, dots, underscores, or hyphens."
    return True, ""


def validate_email(email: str) -> tuple[bool, str]:
    """Validate email format."""
    if not isinstance(email, str):
        return False, "Email must be a text value."
    e = email.strip().lower()
    if len(e) > 254 or not EMAIL_RE.match(e):
        return False, "Please enter a valid email address."
    return True, ""


def validate_full_name(full_name: str) -> tuple[bool, str]:
    """Validate display/full name."""
    if not isinstance(full_name, str):
        return False, "Full name must be a text value."
    name = sanitize_text(full_name, 80)
    if len(name) < 2:
        return False, "Full name must be at least 2 characters."
    if "<" in name or ">" in name:
        return False, "Full name cannot contain angle brackets."
    return True, ""


def estimate_password_entropy(password: str) -> float:
    """Estimate Shannon-style character-pool entropy in bits."""
    if not password:
        return 0.0
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 33
    if pool == 0:
        return 0.0
    # Slight penalty for low unique character ratio (e.g. "AAAAAAAAAA")
    unique_ratio = len(set(password)) / max(1, len(password))
    base_bits = len(password) * math.log2(pool)
    return round(base_bits * (0.65 + 0.35 * unique_ratio), 1)


def evaluate_password(
    password: str,
    username: str = "",
    email: str = "",
) -> dict[str, Any]:
    """Evaluate password strength against policy and return detailed checks."""
    if not isinstance(password, str):
        password = ""

    lower_pw = password.lower()
    alnum_pw = re.sub(r"[^a-z0-9]", "", lower_pw)

    has_min_length = len(password) >= config.MIN_PASSWORD_LENGTH
    has_max_length = len(password) <= config.MAX_PASSWORD_LENGTH
    has_upper = bool(re.search(r"[A-Z]", password))
    has_lower = bool(re.search(r"[a-z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^A-Za-z0-9\s]", password))
    not_common = lower_pw not in COMMON_PASSWORDS and alnum_pw not in COMMON_PASSWORDS

    user_tokens = []
    if username and len(username.strip()) >= 3:
        user_tokens.append(username.strip().lower())
    if email and "@" in email:
        local = email.split("@", 1)[0].strip().lower()
        if len(local) >= 3:
            user_tokens.append(local)
    no_personal_info = not any(tok in lower_pw for tok in user_tokens) if user_tokens else True

    no_long_repeat = not bool(re.search(r"(.)\1{3,}", password))

    checks = {
        "min_length": has_min_length,
        "max_length": has_max_length,
        "uppercase": has_upper,
        "lowercase": has_lower,
        "digit": has_digit,
        "special": has_special,
        "not_common": not_common,
        "no_personal_info": no_personal_info,
        "no_repeat": no_long_repeat,
    }

    entropy = estimate_password_entropy(password)
    score = 0
    if has_min_length:
        score += 20
    if len(password) >= 14:
        score += 10
    if has_upper:
        score += 12
    if has_lower:
        score += 12
    if has_digit:
        score += 12
    if has_special:
        score += 14
    if not_common:
        score += 10
    if no_personal_info:
        score += 5
    if no_long_repeat:
        score += 5
    if not not_common:
        score = min(score, 20)

    if score >= 85 and entropy >= 60:
        label = "Strong"
    elif score >= 65:
        label = "Good"
    elif score >= 40:
        label = "Fair"
    else:
        label = "Weak"

    errors: list[str] = []
    if not has_min_length:
        errors.append(f"Password must be at least {config.MIN_PASSWORD_LENGTH} characters long.")
    if not has_max_length:
        errors.append(f"Password must be at most {config.MAX_PASSWORD_LENGTH} characters long.")
    if not has_upper:
        errors.append("Include at least one uppercase letter (A-Z).")
    if not has_lower:
        errors.append("Include at least one lowercase letter (a-z).")
    if not has_digit:
        errors.append("Include at least one number (0-9).")
    if not has_special:
        errors.append("Include at least one special character (e.g., !@#$%^&*).")
    if not not_common:
        errors.append("This password appears in common breached password lists.")
    if not no_personal_info:
        errors.append("Password must not contain your username or email name.")
    if not no_long_repeat:
        errors.append("Avoid repeating the same character 4 or more times in a row.")

    return {
        "valid": len(errors) == 0,
        "score": min(100, score),
        "entropy_bits": entropy,
        "label": label,
        "checks": checks,
        "errors": errors,
    }


def hash_password(password: str) -> tuple[str, str]:
    """Hash a password using salted scrypt (memory-hard KDF).

    Returns (encoded_hash, salt_b64).
    """
    salt = secrets.token_bytes(config.SALT_BYTES)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=config.SCRYPT_N,
        r=config.SCRYPT_R,
        p=config.SCRYPT_P,
        dklen=config.SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(dk).decode("ascii")
    encoded = f"scrypt${config.SCRYPT_N}${config.SCRYPT_R}${config.SCRYPT_P}${salt_b64}${hash_b64}"
    return encoded, salt_b64


def verify_password(password: str, encoded_hash: str) -> bool:
    """Verify password against stored scrypt hash using constant-time comparison."""
    try:
        parts = encoded_hash.split("$")
        if len(parts) != 6 or parts[0] != "scrypt":
            return False
        n = int(parts[1])
        r = int(parts[2])
        p = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"))
        expected_dk = base64.b64decode(parts[5].encode("ascii"))
        computed_dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected_dk),
        )
        return hmac.compare_digest(computed_dk, expected_dk)
    except Exception:
        return False


def generate_token(nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return secrets.token_urlsafe(nbytes)


def hash_token(token: str) -> str:
    """Hash a session/CSRF token with SHA-256 before storing in the database."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def constant_time_equals(a: str | None, b: str | None) -> bool:
    """Safely compare two strings in constant time."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------------------
# TOTP (RFC 6238) Pure-Python Implementation (Google Authenticator compatible)
# ---------------------------------------------------------------------------

def generate_totp_secret() -> str:
    """Generate a random 160-bit Base32 secret (no padding) for TOTP 2FA."""
    raw = secrets.token_bytes(20)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _totp_at_counter(secret_b32: str, counter: int, digits: int = config.TOTP_DIGITS) -> str:
    padded = secret_b32.strip().upper().replace(" ", "")
    padding_needed = (-len(padded)) % 8
    padded += "=" * padding_needed
    key = base64.b32decode(padded.encode("ascii"))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def generate_totp_code(secret_b32: str, timestamp: float | None = None) -> str:
    """Compute the current 6-digit TOTP code for a given Base32 secret."""
    ts = time.time() if timestamp is None else timestamp
    counter = int(ts // config.TOTP_PERIOD)
    return _totp_at_counter(secret_b32, counter)


def verify_totp_code(secret_b32: str, code: str, timestamp: float | None = None) -> bool:
    """Verify a 6-digit TOTP code with +/- window tolerance using constant-time comparison."""
    if not secret_b32 or not isinstance(code, str):
        return False
    cleaned = code.strip().replace(" ", "")
    if not TOTP_CODE_RE.match(cleaned):
        return False
    ts = time.time() if timestamp is None else timestamp
    current_counter = int(ts // config.TOTP_PERIOD)
    for delta in range(-config.TOTP_WINDOW, config.TOTP_WINDOW + 1):
        expected = _totp_at_counter(secret_b32, current_counter + delta)
        if hmac.compare_digest(cleaned, expected):
            return True
    return False


def build_otpauth_uri(secret_b32: str, account_email: str) -> str:
    """Build standard otpauth:// URI compatible with authenticator apps."""
    label = quote(f"{config.TOTP_ISSUER}:{account_email}")
    issuer = quote(config.TOTP_ISSUER)
    return (
        f"otpauth://totp/{label}?secret={secret_b32}&issuer={issuer}"
        f"&algorithm=SHA1&digits={config.TOTP_DIGITS}&period={config.TOTP_PERIOD}"
    )


def mask_hash_preview(encoded_hash: str) -> str:
    """Return a truncated non-sensitive preview of a stored scrypt hash for inspection UI."""
    if not encoded_hash:
        return ""
    if len(encoded_hash) <= 44:
        return encoded_hash
    return f"{encoded_hash[:26]}...{encoded_hash[-14:]}"
