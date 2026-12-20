# AuthGuard — Authentication Security & Alerting System

> **Cyber Security Internship Final Project**  
> **Topic:** Authentication Security  
> **Problem Statement:** *Weak login systems allow unauthorized access due to lack of proper validation.*  
> **Solution:** A hardened, zero-dependency web authentication system with strong input validation, salted `scrypt` hashing, brute-force lockout, IP rate limiting, RFC 6238 TOTP 2FA, hardened sessions, CSRF protection, and real-time security alerts.

---

## Features

- **Strict Input Validation & Injection Detection:** Validates usernames, emails, full names, and passwords both client- and server-side. Actively flags SQL Injection and XSS payloads, executes strictly parameterized SQLite queries, and raises `CRITICAL` alerts on attack attempts.
- **Strong Password Policy & Breach Check:** Enforces 10+ characters, uppercase, lowercase, digits, special symbols, no personal info, no 4+ repeated chars, entropy calculation, and rejection of commonly breached passwords (`password123`, `qwerty123`, etc.).
- **Salted `scrypt` Password Hashing:** Every password is stored using a unique 32-byte CSPRNG salt and memory-hard `hashlib.scrypt` (`N=16384, r=8, p=1`), verified in constant time with `hmac.compare_digest()`.
- **Brute-Force Protection & Account Lockout:** Escalates security alerts after 3 failed login attempts and automatically locks the account for 15 minutes (`HTTP 423 Locked`) after 5 consecutive failures.
- **Sliding-Window IP Rate Limiting:** Throttles excessive auth bursts (`HTTP 429 Too Many Requests` + `Retry-After`) and raises rate-limit alerts.
- **Two-Factor Authentication (TOTP / RFC 6238):** Pure-Python TOTP implementation compatible with Google Authenticator, Authy, and Microsoft Authenticator.
- **Hardened Sessions & CSRF Protection:** 256-bit CSPRNG session tokens stored strictly as SHA-256 hashes in SQLite; `HttpOnly; SameSite=Strict` cookies; session rotation on login; idle/absolute expiration; remote revocation; `X-CSRF-Token` validation on state-changing routes.
- **Real-Time Security Alerts & SIEM Logging:** Severity-tagged alerts (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) displayed inside the SOC console, mirrored to `logs/security_alerts.jsonl`, and logged as simulated outbound notifications in `logs/alert_notifications.log`.
- **Security Posture Score & Recommendations:** Calculates a dynamic 0–100 posture score per user with prioritized hardening guidance.
- **Role-Based Admin Console & Backend Proof:** Admins can inspect SQLite table metrics, masked `scrypt` hash/salt previews, active sessions, audit logs, outbound alert logs, and unlock locked accounts.

---

## Project Structure

```text
CyberSecurityIntership(Swaraj)/
├── app.py                         # Entrypoint: python app.py
├── authguard/
│   ├── config.py                  # Security policy constants & env settings
│   ├── security.py                # scrypt KDF, TOTP 2FA, validation, CSRF, breach list
│   ├── database.py                # SQLite WAL schema, parameterized CRUD, rate limits, seed data
│   ├── alerts.py                  # SIEM JSONL & simulated email alert dispatcher
│   └── server.py                  # ThreadingHTTPServer, CSP/security headers, REST API
├── static/
│   ├── index.html                 # Semantic HTML5 UI (Auth + SOC Console)
│   ├── styles.css                 # Modern responsive enterprise security theme
│   └── app.js                     # XSS-safe ES6+ frontend (textContent DOM)
├── tests/
│   └── test_security.py           # 10 automated end-to-end security tests
├── scripts/
│   ├── generate_diagrams.py       # Generates architecture & flow diagrams (PNG)
│   ├── capture_all.py             # Runs temp server + Chrome CDP screenshot capture
│   ├── capture_screenshots.mjs    # Headless Chrome screenshot driver (Node.js 24)
│   └── generate_report.py         # Builds AuthGuard_Project_Report.docx & .pdf
├── docs/
│   ├── AuthGuard_Project_Report.docx
│   ├── AuthGuard_Project_Report.pdf
│   └── screenshots/               # Captured proof-of-work screenshots & diagrams
├── requirements.txt               # Zero mandatory runtime dependencies
└── .gitignore
```

---

## Quick Start

**Requirements:** Python 3.10+ (zero external runtime packages required!)

```bash
# 1. Start AuthGuard
python app.py

# 2. Open in your browser
# http://127.0.0.1:8085
```

### Demo Credentials (Local Sandbox)

| Role | Email / Username | Password | Notes |
| --- | --- | --- | --- |
| **Admin** | `admin@authguard.local` (`admin`) | `Admin@Guard2026!` | Full SOC Dashboard, Alerts, Audit Logs & Backend SQLite Inspector |
| **Standard User** | `swaraj@authguard.local` (`swaraj`) | `Swaraj@Sec2026!` | Standard role; enable TOTP 2FA anytime in Security Settings |

> Set `AUTHGUARD_SEED_DEMO=0` in production environments to disable automatic demo account seeding.

---

## Run Automated Security Tests

```bash
python -m unittest discover -s tests -v
```

Verifies:
1. Salted `scrypt` hashing uniqueness & constant-time verification
2. Weak, common/breached, and personal-info password rejection
3. HTTP security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
4. SQL Injection & XSS payload blocking + `CRITICAL` alert generation
5. Registration, `HttpOnly` session cookies, CSRF token enforcement, duplicate rejection & RBAC
6. Brute-force attack protection (alerts at 3 fails, lockout at 5 fails) & admin unlock
7. TOTP RFC 6238 Two-Factor Authentication enrollment & 2-step login flow
8. Sliding-window IP rate limiting (`HTTP 429`)
9. Password change re-hashing & automatic revocation of other active sessions
10. Backend inspector zero-plaintext / SHA-256 session-token guarantee

---

## Regenerating Reports & Screenshots

```bash
# Optional packages for report generation:
pip install python-docx reportlab pillow

python scripts/generate_diagrams.py
python scripts/capture_all.py
python scripts/generate_report.py
```

---

## Publishing to GitHub

```bash
git init
git add .
git commit -m "Initial commit: AuthGuard Authentication Security System"
git branch -M main
git remote add origin https://github.com/<your-username>/authguard-authentication-security.git
git push -u origin main
```

After pushing, replace the placeholder repository URL inside `docs/AuthGuard_Project_Report.docx` / `scripts/generate_report.py` with your real GitHub link and regenerate the reports.
