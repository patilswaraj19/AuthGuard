"""Generate professionally formatted Word (.docx) and PDF (.pdf) reports for AuthGuard."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor
from PIL import Image as PILImage

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Image as RLImage,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "docs" / "screenshots"
DOCX_OUT = ROOT / "docs" / "AuthGuard_Project_Report.docx"
PDF_OUT = ROOT / "docs" / "AuthGuard_Project_Report.pdf"

# Brand Palette
NAVY = "#0B1220"
BLUE = "#1D4ED8"
BLUE_LIGHT = "#EFF6FF"
SLATE = "#334155"
MUTED = "#64748B"
BORDER = "#CBD5E1"
GREEN = "#059669"
GREEN_BG = "#ECFDF5"
ROW_ALT = "#F8FAFC"

NAVY_RGB = RGBColor(0x0B, 0x12, 0x20)
BLUE_RGB = RGBColor(0x1D, 0x4E, 0xD8)
SLATE_RGB = RGBColor(0x33, 0x41, 0x55)
MUTED_RGB = RGBColor(0x64, 0x74, 0x8B)
WHITE_RGB = RGBColor(0xFF, 0xFF, 0xFF)


# =====================================================================
# Shared Report Content (Strictly aligned with Internship Guidelines)
# =====================================================================
META = {
    "title": "AuthGuard: Secure Authentication & Alerting System",
    "subtitle": "Cyber Security Internship — Final Project Report",
    "topic": "Authentication Security",
    "problem_headline": "Weak login systems allow unauthorized access due to lack of proper validation.",
    "solution_headline": "A secure login system with strong authentication, validation, and real-time security alerts.",
    "student": "Swaraj  [Add Full Name / Roll No. if required]",
    "repo_placeholder": "https://github.com/<your-github-username>/authguard-authentication-security",
    "tutorial_link": "https://drive.google.com/file/d/1doZt1EjW9eK9fuBrtco3Nn_VzwkS3fbR/view?usp=drive_link",
    "date": "December 2026",
    "version": "v1.0.0",
}

COMPARISON_ROWS = [
    ("Password Storage", "Plaintext or unsalted MD5/SHA-1 hashes", "Salted scrypt KDF (N=16384, 32B CSPRNG salt) + constant-time verify"),
    ("Password Strength", "Accepts short or common passwords like '123456'", "Enforces 10+ chars, mixed case, digits, symbols, entropy & breach list"),
    ("Brute-Force Defense", "Unlimited login retries allowed", "Escalating alerts (3 fails), 15-min auto-lockout (5 fails) & IP 429 rate limit"),
    ("Input Validation", "Unchecked fields vulnerable to SQLi / XSS", "Strict regex validation, parameterized SQL, injection detection & CSP"),
    ("Error Responses", "Leaks 'User does not exist' vs 'Wrong password'", "Generic errors + dummy scrypt timing shield prevent user enumeration"),
    ("Multi-Factor Auth", "Single-factor password only", "Built-in RFC 6238 TOTP 2FA compatible with Google Authenticator / Authy"),
    ("Session Security", "Predictable/raw tokens stored in DB", "256-bit CSPRNG tokens stored SHA-256 hashed; HttpOnly, SameSite=Strict, CSRF"),
    ("Threat Visibility", "No logging or attack notification", "Real-time severity alerts, audit logs, SIEM JSONL & simulated email log"),
]

FEATURES = [
    ("1. User Registration & Strict Input Validation",
     "Enforces strict server-side and client-side validation on full names, usernames, emails, and passwords using regex whitelists and length caps. Actively inspects inputs for SQL injection and XSS payloads, blocking malicious attempts while raising CRITICAL security alerts."),
    ("2. Live Password Policy, Entropy & Breach Check",
     "Evaluates every password against an 8-point security checklist requiring 10+ characters, uppercase, lowercase, digits, special symbols, zero personal info, and no 4+ repeated characters. Rejects frequently breached passwords (e.g., password123, qwerty123) and displays real-time strength score and bit entropy."),
    ("3. Backend Encryption with Salted scrypt Hashing",
     "Hashes every user password with a unique 32-byte cryptographically secure random salt using Python's memory-hard hashlib.scrypt (N=16384, r=8, p=1). Verification uses hmac.compare_digest() for constant-time comparison, eliminating rainbow-table, GPU-cracking, and timing side-channel risks."),
    ("4. Brute-Force Protection & Automatic Account Lockout",
     "Tracks consecutive failed sign-in attempts per user account in SQLite. Raises HIGH severity alerts starting at attempt 3 and automatically locks the account for 15 minutes (HTTP 423 Locked) after 5 consecutive failures, with administrator unlock support in the SOC console."),
    ("5. Sliding-Window IP Rate Limiting",
     "Enforces per-IP sliding-window throttling on /api/auth/login, /api/auth/register, and /api/auth/2fa/verify endpoints. Excessive automated bursts receive HTTP 429 Too Many Requests with Retry-After headers and trigger HIGH severity rate-limit alerts."),
    ("6. Two-Factor Authentication (TOTP / RFC 6238)",
     "Provides a pure-Python RFC 6238 Time-Based One-Time Password implementation compatible with Google Authenticator, Authy, and Microsoft Authenticator. Users can enroll via Base32 secret or otpauth:// URI, verify 6-digit codes during login, and disable 2FA only after password re-confirmation."),
    ("7. Hardened Session Management & CSRF Protection",
     "Generates 256-bit CSPRNG session tokens and stores only their SHA-256 hashes in SQLite, ensuring even a database dump cannot hijack active sessions. Cookies carry HttpOnly and SameSite=Strict flags, sessions rotate on login, expire on idle/absolute TTL, and enforce X-CSRF-Token checks on all POST mutations."),
    ("8. Real-Time Security Alerts Dashboard & SIEM Stream",
     "Generates severity-tagged alerts (INFO, LOW, MEDIUM, HIGH, CRITICAL) for failed logins, lockouts, SQLi/XSS probes, CSRF violations, rate limits, and new-IP logins. Alerts surface in the SOC web UI with filtering and acknowledgement, mirror to logs/security_alerts.jsonl, and dispatch simulated notifications."),
    ("9. Security Posture Score & Resource Recommendations",
     "Computes a dynamic 0–100 account security posture score reflecting 2FA status, failed login history, and active session hygiene. Displays prioritized, actionable recommendations guiding users toward OWASP and NIST SP 800-63B best practices."),
    ("10. Role-Based Admin Console, Backend Inspector & Audit Logs",
     "Enforces strict RBAC separating standard users from security administrators. Admins access a complete immutable audit trail, SQLite table counts, masked scrypt hash/salt previews proving plaintext passwords never persist, remote session revocation, account unlock tools, and an outbound notification log viewer."),
]

TECH_STACK = [
    ("Backend Runtime", "Python 3.10+ (tested on Python 3.14)", "Zero-dependency HTTP server (ThreadingHTTPServer), REST API, and business logic"),
    ("Cryptography & Auth", "hashlib.scrypt, hmac, secrets, base64", "Salted memory-hard password hashing, constant-time verify, CSPRNG tokens, RFC 6238 TOTP"),
    ("Database Layer", "SQLite 3 (WAL Mode)", "Normalized relational storage using strictly parameterized SQL queries against injection"),
    ("Frontend UI", "HTML5, CSS3, Vanilla JavaScript (ES6+)", "Responsive SOC dashboard, live strength meter, XSS-safe DOM rendering, zero CDN deps"),
    ("Alerting & Logging", "JSONL Stream + Notification Log", "SIEM-compatible logs/security_alerts.jsonl & simulated email alert dispatch log"),
    ("Security Headers", "CSP, X-Frame-Options, nosniff, Referrer-Policy", "Mitigates clickjacking, MIME sniffing, inline-script XSS, and cross-origin leaks"),
    ("Automated Testing", "Python unittest + urllib", "10 end-to-end tests covering crypto, SQLi, XSS, CSRF, RBAC, lockout, 2FA & rate limits"),
    ("Screenshot & Diagrams", "Headless Chrome CDP (Node.js 24) & Pillow", "Automated live browser proof-of-work screenshots and crisp vector-style diagrams"),
    ("Documentation", "python-docx & ReportLab", "Automated generation of polished Word (.docx) and PDF (.pdf) submission reports"),
    ("Version Control", "Git & GitHub", "Open-source repository hosting, source code documentation, and submission link"),
]

SCREENSHOTS = [
    ("01_login_homepage.png", "Figure 6.1 — AuthGuard Homepage & Hardened Sign-In Portal",
     "Displays the split-screen authentication portal highlighting implemented defense-in-depth controls, sandbox demo credentials, and clean credential sign-in form with HttpOnly session handling."),
    ("02_register_password_strength.png", "Figure 6.2 — User Registration with Live Password Policy & Entropy Meter",
     "Demonstrates real-time server-backed password evaluation scoring 'Cobalt!Vault#2026' at 100/100 (Strong) with 8 passed policy checks including length, mixed case, digits, symbols, breach list, and personal info check."),
    ("03_bruteforce_lockout_alert.png", "Figure 6.3 — Brute-Force Defense & Automatic Account Lockout",
     "Live demonstration after 5 consecutive failed sign-in attempts against 'swaraj@authguard.local'. AuthGuard returns HTTP 423 Locked, blocks further login attempts for 15 minutes, and raises a CRITICAL security alert."),
    ("04_admin_dashboard_overview.png", "Figure 6.4 — Security Administrator Overview Dashboard",
     "Real-time SOC summary displaying Security Posture Score, Unread Alerts counter, Blocked/Failed Events, Active Sessions, prioritized recommendations, and active OWASP/NIST policy tiles."),
    ("05_security_alerts.png", "Figure 6.5 — Real-Time Security Alerts Console",
     "Severity-filtered alert feed displaying CRITICAL (SQL Injection blocked, Account Locked), HIGH (Brute-Force warning), MEDIUM, LOW, and INFO events with source IP, target user, UTC timestamp, and acknowledge controls."),
    ("06_audit_logs.png", "Figure 6.6 — Authentication Audit Trail",
     "Structured chronological log of authentication events (REGISTER, LOGIN_SUCCESS, LOGIN_FAILED, ACCOUNT_LOCKED, INJECTION_ATTEMPT, MFA_ENABLED) with status badges and client metadata."),
    ("07_totp_2fa_setup.png", "Figure 6.7 — Two-Factor Authentication (TOTP RFC 6238) Enrollment",
     "Shows generated 160-bit Base32 setup key with Copy button, standard otpauth:// URI, 30-second expiry/clock-sync notice, and 6-digit verification workflow to activate multi-factor authentication."),
    ("08_backend_database_proof.png", "Figure 6.8 — Backend SQLite Proof of Work & Outbound Alert Dispatch Log",
     "Admin-only Backend & Users inspector proving table row counts, per-user salted scrypt hash previews (no plaintext passwords), live lockout state with Unlock action, and simulated email/SIEM alert log output."),
    ("09_security_test_results.png", "Figure 6.9 — Automated Security Verification Test Suite Output",
     "Terminal execution of 'python -m unittest discover -s tests -v' verifying 10/10 security tests passing — including scrypt uniqueness, SQLi/XSS blocking, CSRF enforcement, RBAC, brute-force lockout, 2FA, and HTTP 429 rate limiting."),
]

FUTURE_SCOPE = [
    ("Passkeys & WebAuthn (FIDO2)", "Integrate passwordless biometric and hardware security key authentication (YubiKey, Touch ID, Windows Hello) to make credential phishing mathematically infeasible."),
    ("Live Email, SMS & Webhook Alerts", "Connect SMTP, Twilio, Slack, Discord, and Microsoft Teams webhooks so CRITICAL security alerts reach users and SOC analysts within seconds."),
    ("GeoIP Anomaly & Impossible Travel Detection", "Enrich login IPs with MaxMind GeoIP data to flag logins originating from suspicious countries or physically impossible travel intervals."),
    ("Mobile Companion Authenticator App", "Build a cross-platform Flutter/React Native app supporting push-based login approval ('Approve / Deny Sign-In'), TOTP codes, and instant lock-account alerts."),
    ("Enterprise SSO & Federation (OAuth 2.0 / OIDC)", "Add OpenID Connect, SAML 2.0, and 'Sign in with Google/GitHub' federation so organizations can centralize identity governance."),
    ("PostgreSQL & Redis Distributed Scaling", "Replace single-node SQLite with PostgreSQL for high-concurrency persistence and Redis for sub-millisecond distributed rate limiting and session storage."),
    ("Risk-Adaptive Authentication (ML Engine)", "Train an anomaly-detection model over login time, IP reputation, device fingerprint, and typing patterns to trigger step-up 2FA only when risk spikes."),
    ("Containerization & Penetration Testing CI/CD", "Package AuthGuard with Docker, reverse-proxy TLS (Nginx/Caddy), automated OWASP ZAP dynamic scans, and Bandit static security checks in GitHub Actions."),
]

OWASP_ROWS = [
    ("A01:2021 Broken Access Control", "RBAC enforced on all /api/admin/* endpoints; ownership checks on alerts/sessions", "Verified (Test 05)"),
    ("A02:2021 Cryptographic Failures", "Salted scrypt KDF (32B CSPRNG salt), SHA-256 hashed session tokens, zero plaintext storage", "Verified (Test 01, 10)"),
    ("A03:2021 Injection (SQLi / XSS)", "Parameterized SQLite queries, strict regex validation, textContent DOM, CSP headers", "Verified (Test 04)"),
    ("A05:2021 Security Misconfiguration", "CSP, X-Frame-Options: DENY, nosniff, Referrer-Policy, 64KB body cap, safe static paths", "Verified (Test 03)"),
    ("A07:2021 Auth Failures", "Strong password & breach check, lockout (5 tries), IP rate limit (429), TOTP 2FA, generic errors", "Verified (Test 02, 06–09)"),
    ("A09:2021 Logging & Monitoring Failures", "Structured audit_logs, severity alerts, SIEM JSONL & simulated email notification log", "Verified (Test 04, 06)"),
]


# =====================================================================
# DOCX Helpers & Builder
# =====================================================================
def _set_cell_bg(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color.lstrip("#")}"/>')
    tc_pr.append(shd)


def _set_cell_margins(cell, top=80, bottom=80, left=120, right=120) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_mar = OxmlElement("w:tcMar")
    for m, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tc_mar.append(node)
    tc_pr.append(tc_mar)


def _set_table_borders(table, border_color="CBD5E1") -> None:
    tbl_pr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{border_color}"/>'
        f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="0B1220"/>'
        f'<w:left w:val="none"/>'
        f'<w:right w:val="none"/>'
        f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        f'<w:insideV w:val="none"/>'
        f'</w:tblBorders>'
    )
    tbl_pr.append(borders)


def _add_page_number(paragraph) -> None:
    run = paragraph.add_run()
    fld1 = parse_xml(r'<w:fldChar %s w:fldCharType="begin"/>' % nsdecls("w"))
    instr = parse_xml(r'<w:instrText %s xml:space="preserve"> PAGE </w:instrText>' % nsdecls("w"))
    fld2 = parse_xml(r'<w:fldChar %s w:fldCharType="separate"/>' % nsdecls("w"))
    fld3 = parse_xml(r'<w:fldChar %s w:fldCharType="end"/>' % nsdecls("w"))
    run._r.extend([fld1, instr, fld2, fld3])
    run.font.size = Pt(8.5)
    run.font.color.rgb = MUTED_RGB


def _docx_callout(doc: Document, title: str, text: str, bg_hex=BLUE_LIGHT, accent_hex=BLUE) -> None:
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    tbl.columns[0].width = Inches(6.7)
    cell = tbl.cell(0, 0)
    cell.width = Inches(6.7)
    _set_cell_bg(cell, bg_hex)
    _set_cell_margins(cell, top=110, bottom=110, left=180, right=160)
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_pr.append(
        parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            f'<w:left w:val="single" w:sz="24" w:space="0" w:color="{accent_hex.lstrip("#")}"/>'
            f'<w:top w:val="none"/><w:right w:val="none"/><w:bottom w:val="none"/>'
            f'</w:tcBorders>'
        )
    )
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(2)
    r1 = p.add_run(title + "\n")
    r1.bold = True
    r1.font.size = Pt(10)
    r1.font.color.rgb = NAVY_RGB
    r2 = p.add_run(text)
    r2.font.size = Pt(9.8)
    r2.font.color.rgb = SLATE_RGB
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def _docx_heading(doc: Document, text: str, level: int = 1) -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(16 if level == 1 else 10)
    p.paragraph_format.space_after = Pt(6 if level == 1 else 3)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.bold = True
    if level == 1:
        run.font.size = Pt(15)
        run.font.color.rgb = NAVY_RGB
        pBdr = parse_xml(
            f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="12" w:space="4" w:color="1D4ED8"/></w:pBdr>'
        )
        p._p.get_or_add_pPr().append(pBdr)
    else:
        run.font.size = Pt(11.5)
        run.font.color.rgb = BLUE_RGB


def _docx_para(doc: Document, text: str, space_after: float = 6, bold_prefix: str = "") -> None:
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = 1.18
    p.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY
    if bold_prefix:
        rp = p.add_run(bold_prefix)
        rp.bold = True
        rp.font.size = Pt(10)
        rp.font.color.rgb = NAVY_RGB
    r = p.add_run(text)
    r.font.size = Pt(10)
    r.font.color.rgb = SLATE_RGB


def _docx_bullet(doc: Document, bold_prefix: str, text: str) -> None:
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.15
    if bold_prefix:
        r1 = p.add_run(bold_prefix)
        r1.bold = True
        r1.font.size = Pt(9.8)
        r1.font.color.rgb = NAVY_RGB
    r2 = p.add_run(text)
    r2.font.size = Pt(9.8)
    r2.font.color.rgb = SLATE_RGB


def _docx_table(doc: Document, headers: list[str], rows: Iterable[tuple[str, ...]], col_widths: list[float]) -> None:
    tbl = doc.add_table(rows=1, cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.autofit = False
    _set_table_borders(tbl)
    for idx, h in enumerate(headers):
        cell = tbl.rows[0].cells[idx]
        cell.width = Inches(col_widths[idx])
        _set_cell_bg(cell, NAVY)
        _set_cell_margins(cell, top=90, bottom=90, left=110, right=110)
        p = cell.paragraphs[0]
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h)
        r.bold = True
        r.font.size = Pt(9.2)
        r.font.color.rgb = WHITE_RGB
    for r_idx, row_vals in enumerate(rows):
        row = tbl.add_row()
        trPr = row._tr.get_or_add_trPr()
        trPr.append(OxmlElement("w:cantSplit"))
        bg = ROW_ALT if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row_vals):
            cell = row.cells[c_idx]
            cell.width = Inches(col_widths[c_idx])
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            _set_cell_bg(cell, bg)
            _set_cell_margins(cell, top=70, bottom=70, left=110, right=110)
            p = cell.paragraphs[0]
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.12
            r = p.add_run(val)
            r.bold = c_idx == 0
            r.font.size = Pt(8.9)
            r.font.color.rgb = NAVY_RGB if c_idx == 0 else SLATE_RGB
    doc.add_paragraph().paragraph_format.space_after = Pt(4)


def _docx_figure(doc: Document, filename: str, caption: str, note: str = "", width_in: float = 6.55) -> None:
    path = SHOTS / filename
    if not path.exists():
        return
    p_img = doc.add_paragraph()
    p_img.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_img.paragraph_format.space_before = Pt(6)
    p_img.paragraph_format.space_after = Pt(3)
    p_img.paragraph_format.keep_with_next = True
    p_img.add_run().add_picture(str(path), width=Inches(width_in))

    p_cap = doc.add_paragraph()
    p_cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_cap.paragraph_format.space_after = Pt(2 if note else 8)
    rc = p_cap.add_run(caption)
    rc.bold = True
    rc.font.size = Pt(9.2)
    rc.font.color.rgb = NAVY_RGB
    if note:
        p_note = doc.add_paragraph()
        p_note.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p_note.paragraph_format.space_after = Pt(10)
        rn = p_note.add_run(note)
        rn.italic = True
        rn.font.size = Pt(8.6)
        rn.font.color.rgb = MUTED_RGB


def build_docx() -> None:
    doc = Document()
    section = doc.sections[0]
    section.page_width = Inches(8.27)
    section.page_height = Inches(11.69)
    section.left_margin = Inches(0.75)
    section.right_margin = Inches(0.75)
    section.top_margin = Inches(0.68)
    section.bottom_margin = Inches(0.65)
    section.different_first_page_header_footer = True

    normal = doc.styles["Normal"]
    normal.font.name = "Segoe UI"
    normal.font.size = Pt(10)

    # Header & Footer for content pages
    hdr = section.header
    hp = hdr.paragraphs[0]
    hp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    hr = hp.add_run("AuthGuard — Authentication Security System  |  Cyber Security Internship Report")
    hr.font.size = Pt(8.3)
    hr.font.color.rgb = MUTED_RGB

    ftr = section.footer
    fp = ftr.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fr = fp.add_run("Page ")
    fr.font.size = Pt(8.5)
    fr.font.color.rgb = MUTED_RGB
    _add_page_number(fp)

    # ---------------- COVER PAGE ----------------
    banner = doc.add_table(rows=1, cols=1)
    banner.alignment = WD_TABLE_ALIGNMENT.CENTER
    banner.autofit = False
    banner.columns[0].width = Inches(6.77)
    bc = banner.cell(0, 0)
    bc.width = Inches(6.77)
    _set_cell_bg(bc, NAVY)
    _set_cell_margins(bc, top=420, bottom=420, left=340, right=340)
    bp = bc.paragraphs[0]
    bp.paragraph_format.space_after = Pt(10)
    rt = bp.add_run("CYBER SECURITY INTERNSHIP — FINAL PROJECT REPORT\n\n")
    rt.font.size = Pt(10)
    rt.bold = True
    rt.font.color.rgb = RGBColor(0x93, 0xC5, 0xFD)
    r_title = bp.add_run("AuthGuard\n")
    r_title.font.size = Pt(34)
    r_title.bold = True
    r_title.font.color.rgb = WHITE_RGB
    r_sub = bp.add_run("Secure Authentication, Validation & Real-Time Alerting System")
    r_sub.font.size = Pt(15)
    r_sub.font.color.rgb = RGBColor(0xE2, 0xE8, 0xF0)

    doc.add_paragraph().paragraph_format.space_after = Pt(18)

    _docx_callout(
        doc,
        "SELECTED INTERNSHIP TOPIC: AUTHENTICATION SECURITY",
        f"Problem Statement: {META['problem_headline']}\n"
        f"Proposed Solution: {META['solution_headline']}",
        bg_hex=BLUE_LIGHT,
        accent_hex=BLUE,
    )

    doc.add_paragraph().paragraph_format.space_after = Pt(10)

    _docx_table(
        doc,
        ["Submission Field", "Details"],
        [
            ("Project Name", "AuthGuard — Authentication Security System (v1.0.0)"),
            ("Domain / Topic", "Authentication Security (OWASP Top 10 A07:2021)"),
            ("Submitted By", META["student"]),
            ("Submission Date", META["date"]),
            ("Technology Stack", "Python 3 (Stdlib), SQLite WAL, HTML5, CSS3, Vanilla JS, RFC 6238 TOTP"),
            ("Security Verification", "10 / 10 Automated End-to-End Security Tests Passing"),
            ("Open Source Repository", META["repo_placeholder"]),
        ],
        [2.2, 4.5],
    )

    doc.add_paragraph().paragraph_format.space_after = Pt(18)

    _docx_heading(doc, "Document Contents", level=2)
    toc_items = [
        "1. Selected Problem Statement and Reason for Selection",
        "2. Problem Statement (Detailed Analysis) & Project Objective",
        "3. Proposed Solution & System Architecture",
        "4. Project Features",
        "5. Technology Stack",
        "6. Project Screenshots (Proof of Work)",
        "7. Open Source Repository & Quick Start Guide",
        "8. Future Scope",
        "Appendix A: OWASP Top 10 & Security Verification Matrix",
    ]
    for item in toc_items:
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(3)
        r = p.add_run(f"   {item}")
        r.font.size = Pt(10)
        r.font.color.rgb = SLATE_RGB

    doc.add_page_break()

    # ---------------- SECTION 1 ----------------
    _docx_heading(doc, "1. Selected Problem Statement and Reason for Selection")
    _docx_callout(
        doc,
        "Selected Problem Statement (Authentication Security)",
        f"\"{META['problem_headline']}\"",
    )
    _docx_para(doc, "The selected problem statement centers on preventing unauthorized access to web applications caused by weak, improperly validated, and unmonitored login mechanisms. Specifically, it addresses vulnerabilities across the entire authentication lifecycle: user registration, password policy enforcement, credential storage, brute-force resistance, session handling, multi-factor verification, and security alerting.", bold_prefix="Focus of the Problem Statement: ")
    _docx_para(doc, "Authentication is the primary security perimeter of virtually every modern digital service—banking portals, academic systems, healthcare records, e-commerce sites, and enterprise SaaS dashboards. According to OWASP Top 10 (A07:2021 — Identification and Authentication Failures) and major annual breach reports, weak credentials, credential stuffing, and brute-force attacks remain among the most common initial access vectors used by attackers. Choosing Authentication Security allowed me to engineer a realistic, defense-in-depth web application demonstrating how strong cryptographic standards, layered input validation, and real-time threat monitoring work together to stop account takeover before data breaches occur.", bold_prefix="Why This Issue Is Important: ")

    # ---------------- SECTION 2 ----------------
    _docx_heading(doc, "2. Problem Statement (Detailed Analysis) & Project Objective")
    _docx_bullet(doc, "What is the problem? ", "Many web applications rely on fragile login systems that accept weak or breached passwords, store passwords insecurely (plaintext or fast unsalted hashes), lack input sanitization against SQL injection/XSS, expose user-enumeration clues, allow unlimited failed retries, manage raw session tokens poorly, and fail to notify users or administrators when attacked.")
    _docx_bullet(doc, "Where does this problem exist? ", "It frequently exists in student and startup web portals, legacy enterprise intranets, SMB admin panels, custom PHP/Python/Node APIs deployed without battle-tested auth guardrails, and applications lacking multi-factor authentication or automated log monitoring.")
    _docx_bullet(doc, "Who is affected? ", "End users lose personal, financial, and identity data; system administrators face incident-response fallout and downtime; organizations suffer regulatory penalties (GDPR, DPDP Act, PCI-DSS) and severe reputational damage.")
    _docx_bullet(doc, "Why is it serious? ", "A single compromised login bypasses every downstream authorization control inside the application. Because attackers automate millions of credential-stuffing and dictionary guesses per hour using botnets, an unthrottled login form can be breached within minutes—often completely unnoticed until data is exfiltrated.")
    _docx_bullet(doc, "What could happen if it is not solved? ", "Unresolved authentication weaknesses lead directly to full account takeovers, privilege escalation to admin dashboards, database theft via SQL injection, persistent session hijacking, lateral movement into connected systems, financial fraud, and loss of user trust.")

    _docx_heading(doc, "Project Objectives", level=2)
    for obj in [
        "Design and build a working full-stack secure web authentication application (AuthGuard) with zero fragile runtime dependencies.",
        "Eliminate weak credentials and plaintext storage using strict password policies, breach checks, and salted memory-hard scrypt hashing.",
        "Prevent automated attacks through sliding-window IP rate limiting, 5-attempt automatic account lockout, and constant-time verification.",
        "Support RFC 6238 TOTP Two-Factor Authentication (2FA) and hardened, SHA-256 hashed HttpOnly/SameSite=Strict sessions with CSRF protection.",
        "Deliver real-time, severity-tagged security alerts, an immutable audit trail, and an admin SQLite proof-of-work console validated by automated tests.",
    ]:
        _docx_bullet(doc, "", obj)

    # ---------------- SECTION 3 ----------------
    _docx_heading(doc, "3. Proposed Solution")
    _docx_para(doc, "AuthGuard is a defense-in-depth web application and Security Operations Center (SOC) console designed to replace vulnerable login flows with hardened authentication, continuous input validation, and real-time security alerting. Unlike simple login demos, AuthGuard enforces security at every layer—from client UX feedback and HTTP security headers to cryptographic storage and SIEM-ready audit logging.", bold_prefix="What the Project Is: ")
    _docx_para(doc, "When a user attempts to sign up or sign in, every request first passes through HTTP security headers (CSP, X-Frame-Options: DENY, nosniff), a 64 KB body cap, and a sliding-window IP rate limiter (returning HTTP 429 on abuse). Next, inputs are strictly validated and scanned for SQLi/XSS payloads—queries are always executed via parameterized SQLite statements. Passwords are evaluated against an 8-rule strength policy and hashed using a unique 32-byte salt with scrypt (N=16384, r=8, p=1), verified in constant time. Failed attempts escalate alerts at try 3 and auto-lock the account at try 5. If 2FA is enabled, a short-lived TOTP challenge verifies a 6-digit authenticator code. Upon success, AuthGuard rotates the session, stores only the SHA-256 hash of the session token, issues HttpOnly/SameSite=Strict cookies with a CSRF token, and logs every event.", bold_prefix="How the System Works: ")

    _docx_figure(doc, "architecture_diagram.png", "Figure 3.1 — AuthGuard System Security Architecture", "Three-tier defense-in-depth design covering Client Hardening, Middleware/Crypto Engine, and SQLite + Alerting Layer.")
    _docx_figure(doc, "auth_flow_diagram.png", "Figure 3.2 — Secure Login & Automated Alerting Decision Flow", "Every authentication attempt is gated by rate limiting, validation, lockout, scrypt verification, optional 2FA, and audit logging.")

    _docx_heading(doc, "Comparison: Weak Login System vs. AuthGuard", level=2)
    _docx_table(doc, ["Security Dimension", "Weak / Vulnerable Login System", "AuthGuard Secure Solution"], COMPARISON_ROWS, [1.55, 2.35, 2.8])

    _docx_para(doc, "AuthGuard serves three core personas: (1) End Users who need a frictionless yet safe login experience with password strength guidance, 2FA, and active session control; (2) Security Administrators / SOC Analysts who monitor real-time severity alerts, audit logs, locked accounts, and backend storage health; and (3) Developers & Internship Evaluators who can inspect clean, testable authentication security primitives and verify defenses through the automated test suite.", bold_prefix="Who Will Use the Application: ")

    # ---------------- SECTION 4 ----------------
    _docx_heading(doc, "4. Project Features")
    for title, desc in FEATURES:
        _docx_bullet(doc, f"{title}: ", desc)

    # ---------------- SECTION 5 ----------------
    _docx_heading(doc, "5. Technology Stack")
    _docx_table(doc, ["Layer / Category", "Technology / Library", "Role in AuthGuard"], TECH_STACK, [1.55, 2.15, 3.0])

    doc.add_page_break()

    # ---------------- SECTION 6 ----------------
    _docx_heading(doc, "6. Project Screenshots (Proof of Work)")
    _docx_para(doc, "The screenshots below were captured directly from the live running AuthGuard web application using automated headless browser rendering and real test execution, demonstrating homepage interface, key security workflows, live alert generation, backend SQLite storage, and automated test verification.")

    for fname, caption, note in SCREENSHOTS:
        w = 6.2 if fname != "09_security_test_results.png" else 6.4
        _docx_figure(doc, fname, caption, note, width_in=w)

    # ---------------- SECTION 7 ----------------
    _docx_heading(doc, "7. Open Source Repository")
    _docx_para(doc, "Upload this complete project folder to your GitHub account and replace the placeholder URL below with your live repository link before final submission. Follow the internship tutorial video for creating and publishing a GitHub repository.")
    _docx_callout(
        doc,
        "GitHub Repository Link (Replace With Your Live URL Before Submitting)",
        f"Repository URL : {META['repo_placeholder']}\n"
        f"Tutorial Video : {META['tutorial_link']}",
        bg_hex=GREEN_BG,
        accent_hex=GREEN,
    )
    _docx_bullet(doc, "Repository Structure: ", "app.py (entrypoint), authguard/ (config, security, database, alerts, server), static/ (index.html, styles.css, app.js), tests/test_security.py, scripts/ (diagram, screenshot & report generators), docs/ (reports & screenshots), requirements.txt, .gitignore, and README.md.")
    _docx_bullet(doc, "Local Quick Start: ", "Clone the repository, ensure Python 3.10+ is installed, run 'python app.py', and open http://127.0.0.1:8085 in any browser. Run 'python -m unittest discover -s tests -v' to execute all 10 automated security checks.")

    # ---------------- SECTION 8 ----------------
    _docx_heading(doc, "8. Future Scope")
    for title, desc in FUTURE_SCOPE:
        _docx_bullet(doc, f"{title}: ", desc)

    # ---------------- APPENDIX A ----------------
    _docx_heading(doc, "Appendix A: OWASP Top 10 Alignment & Test Matrix")
    _docx_table(doc, ["OWASP Category", "Implemented Mitigation in AuthGuard", "Verification"], OWASP_ROWS, [2.05, 3.55, 1.1])

    DOCX_OUT.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(DOCX_OUT))
    print(f"Saved Word report: {DOCX_OUT}")


# =====================================================================
# PDF Builder (ReportLab)
# =====================================================================
def _pdf_page_chrome(canvas, doc) -> None:
    canvas.saveState()
    w, h = A4
    if doc.page > 1:
        canvas.setStrokeColor(colors.HexColor("#E2E8F0"))
        canvas.line(0.65 * inch, h - 0.52 * inch, w - 0.65 * inch, h - 0.52 * inch)
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawRightString(
            w - 0.65 * inch,
            h - 0.44 * inch,
            "AuthGuard — Authentication Security System  |  Cyber Security Internship Report",
        )
        canvas.drawCentredString(w / 2.0, 0.42 * inch, f"Page {doc.page}")
    canvas.restoreState()


def _scaled_rl_image(path: Path, max_w: float, max_h: float) -> RLImage:
    with PILImage.open(path) as im:
        iw, ih = im.size
    ratio = min(max_w / iw, max_h / ih)
    return RLImage(str(path), width=iw * ratio, height=ih * ratio)


def build_pdf() -> None:
    PDF_OUT.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(PDF_OUT),
        pagesize=A4,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.68 * inch,
        bottomMargin=0.62 * inch,
        title="AuthGuard — Authentication Security System Report",
        author="Swaraj",
    )
    styles = getSampleStyleSheet()
    s_body = ParagraphStyle("Body", parent=styles["Normal"], fontName="Helvetica", fontSize=9.3, leading=13.5, textColor=colors.HexColor(SLATE), alignment=TA_JUSTIFY, spaceAfter=5)
    s_bullet = ParagraphStyle("Bullet", parent=s_body, leftIndent=14, firstLineIndent=-8, spaceAfter=3.5, alignment=TA_LEFT)
    s_h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontName="Helvetica-Bold", fontSize=14, textColor=colors.HexColor(NAVY), spaceBefore=13, spaceAfter=6, keepWithNext=True)
    s_h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=11, textColor=colors.HexColor(BLUE), spaceBefore=9, spaceAfter=4, keepWithNext=True)
    s_cap = ParagraphStyle("Cap", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.6, textColor=colors.HexColor(NAVY), alignment=TA_CENTER, spaceBefore=3, spaceAfter=2)
    s_note = ParagraphStyle("Note", parent=styles["Normal"], fontName="Helvetica-Oblique", fontSize=8, textColor=colors.HexColor(MUTED), alignment=TA_CENTER, spaceAfter=8)
    s_th = ParagraphStyle("TH", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=8.3, textColor=colors.white, leading=10.5)
    s_td = ParagraphStyle("TD", parent=styles["Normal"], fontName="Helvetica", fontSize=8.1, textColor=colors.HexColor(SLATE), leading=10.8)
    s_td_b = ParagraphStyle("TDB", parent=s_td, fontName="Helvetica-Bold", textColor=colors.HexColor(NAVY))

    usable_w = A4[0] - 1.3 * inch
    story = []

    def pdf_callout(title: str, body_html: str, bg=BLUE_LIGHT, accent=BLUE):
        t = Table(
            [[Paragraph(f"<b>{title}</b><br/>{body_html}", ParagraphStyle("CO", parent=s_body, spaceAfter=0, alignment=TA_LEFT, fontSize=9))]],
            colWidths=[usable_w],
        )
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(bg)),
            ("LINEBEFORE", (0, 0), (0, -1), 4, colors.HexColor(accent)),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 13),
            ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ]))
        story.append(t)
        story.append(Spacer(1, 7))

    def pdf_table(headers: list[str], rows: Iterable[tuple[str, ...]], fracs: list[float]):
        col_w = [usable_w * f for f in fracs]
        data = [[Paragraph(h, s_th) for h in headers]]
        for r in rows:
            data.append([Paragraph(r[0], s_td_b)] + [Paragraph(c, s_td) for c in r[1:]])
        t = Table(data, colWidths=col_w, repeatRows=1)
        cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.HexColor("#E2E8F0")),
            ("LINEBELOW", (0, -1), (-1, -1), 1.0, colors.HexColor(NAVY)),
            ("TOPPADDING", (0, 0), (-1, -1), 5.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ]
        for idx in range(1, len(data)):
            if idx % 2 == 0:
                cmds.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor(ROW_ALT)))
        t.setStyle(TableStyle(cmds))
        story.append(t)
        story.append(Spacer(1, 7))

    def pdf_h1(title: str):
        story.append(Paragraph(title, s_h1))
        bar = Table([[""]], colWidths=[usable_w], rowHeights=[2])
        bar.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(BLUE)), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        story.append(bar)
        story.append(Spacer(1, 6))

    # ---------------- COVER PAGE ----------------
    cover = Table(
        [[Paragraph(
            "<font size='9.5' color='#93C5FD'><b>CYBER SECURITY INTERNSHIP — FINAL PROJECT REPORT</b></font><br/><br/>"
            "<font size='30' color='#FFFFFF'><b>AuthGuard</b></font><br/><br/>"
            "<font size='13.5' color='#E2E8F0'>Secure Authentication, Validation &amp; Real-Time Alerting System</font>",
            ParagraphStyle("Cov", parent=s_body, leading=20, alignment=TA_LEFT, spaceAfter=0),
        )]],
        colWidths=[usable_w],
    )
    cover.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(NAVY)),
        ("TOPPADDING", (0, 0), (-1, -1), 40),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 40),
        ("LEFTPADDING", (0, 0), (-1, -1), 28),
        ("RIGHTPADDING", (0, 0), (-1, -1), 24),
    ]))
    story.append(cover)
    story.append(Spacer(1, 22))

    pdf_callout(
        "SELECTED INTERNSHIP TOPIC: AUTHENTICATION SECURITY",
        f"<b>Problem Statement:</b> {META['problem_headline']}<br/>"
        f"<b>Proposed Solution:</b> {META['solution_headline']}",
    )
    story.append(Spacer(1, 8))

    pdf_table(
        ["Submission Field", "Details"],
        [
            ("Project Name", "AuthGuard — Authentication Security System (v1.0.0)"),
            ("Domain / Topic", "Authentication Security (OWASP Top 10 A07:2021)"),
            ("Submitted By", META["student"]),
            ("Submission Date", META["date"]),
            ("Technology Stack", "Python 3 (Stdlib), SQLite WAL, HTML5, CSS3, Vanilla JS, RFC 6238 TOTP"),
            ("Security Verification", "10 / 10 Automated End-to-End Security Tests Passing"),
            ("Open Source Repository", META["repo_placeholder"]),
        ],
        [0.32, 0.68],
    )
    story.append(Spacer(1, 14))
    story.append(Paragraph("Document Contents", s_h2))
    for item in [
        "1. Selected Problem Statement and Reason for Selection",
        "2. Problem Statement (Detailed Analysis) &amp; Project Objective",
        "3. Proposed Solution &amp; System Architecture",
        "4. Project Features",
        "5. Technology Stack",
        "6. Project Screenshots (Proof of Work)",
        "7. Open Source Repository &amp; Quick Start Guide",
        "8. Future Scope",
        "Appendix A: OWASP Top 10 &amp; Security Verification Matrix",
    ]:
        story.append(Paragraph(f"&bull;&nbsp;&nbsp;{item}", s_bullet))
    story.append(PageBreak())

    # ---------------- SECTION 1 ----------------
    pdf_h1("1. Selected Problem Statement and Reason for Selection")
    pdf_callout("Selected Problem Statement (Authentication Security)", f"<i>&ldquo;{META['problem_headline']}&rdquo;</i>")
    story.append(Paragraph("<b>Focus of the Problem Statement:</b> The selected problem statement centers on preventing unauthorized access to web applications caused by weak, improperly validated, and unmonitored login mechanisms. It covers user registration, password policy enforcement, cryptographic storage, brute-force resistance, session security, multi-factor verification, and real-time security alerting.", s_body))
    story.append(Paragraph("<b>Why This Issue Is Important:</b> Authentication is the primary perimeter protecting banking portals, academic platforms, healthcare systems, e-commerce sites, and enterprise SaaS dashboards. Under OWASP Top 10 (A07:2021 — Identification and Authentication Failures), weak passwords, credential stuffing, and brute-force attacks remain among the most exploited real-world attack vectors. Implementing AuthGuard demonstrates how modern cryptography, strict validation, and continuous alerting stop account takeover proactively.", s_body))

    # ---------------- SECTION 2 ----------------
    pdf_h1("2. Problem Statement (Detailed Analysis) &amp; Project Objective")
    for bp, txt in [
        ("What is the problem? ", "Many web apps accept weak/breached passwords, store credentials insecurely (plaintext or unsalted MD5/SHA-1), skip input validation (exposing SQLi/XSS), leak account existence in error messages, permit unlimited login guesses, store raw session tokens, and lack attack alerts."),
        ("Where does this problem exist? ", "Across custom student/startup web portals, legacy intranet dashboards, SMB admin panels, and APIs deployed without hardened authentication controls or monitoring."),
        ("Who is affected? ", "End users suffer identity and data theft; administrators face incident-response disruption; organizations incur regulatory fines (GDPR, DPDP Act, PCI-DSS) and severe trust loss."),
        ("Why is it serious? ", "One compromised login bypasses every downstream authorization boundary. Automated credential-stuffing bots can guess thousands of weak passwords per minute completely undetected without throttling and alerting."),
        ("What could happen if unsolved? ", "Full account takeover, admin privilege escalation, database exfiltration via SQL injection, session hijacking, financial fraud, and systemic reputational harm."),
    ]:
        story.append(Paragraph(f"&bull;&nbsp;&nbsp;<b>{bp}</b>{txt}", s_bullet))

    story.append(Paragraph("Project Objectives", s_h2))
    for obj in [
        "Build a complete, zero-dependency secure authentication web application (AuthGuard) runnable out of the box.",
        "Eliminate weak credentials and plaintext storage via 8-point password policy, breach checks, and salted scrypt hashing.",
        "Stop automated attacks using sliding-window IP rate limiting (429), 5-attempt automatic lockout (423), and constant-time verification.",
        "Implement RFC 6238 TOTP 2FA and hardened SHA-256 hashed HttpOnly/SameSite=Strict sessions protected by CSRF tokens.",
        "Provide real-time severity alerts, immutable audit logs, an admin SQLite proof-of-work console, and 10 passing automated security tests.",
    ]:
        story.append(Paragraph(f"&bull;&nbsp;&nbsp;{obj}", s_bullet))

    # ---------------- SECTION 3 ----------------
    pdf_h1("3. Proposed Solution")
    story.append(Paragraph("<b>What the Project Is:</b> AuthGuard is a defense-in-depth web authentication platform paired with a real-time Security Operations Console (SOC). It replaces vulnerable login forms with layered validation, modern cryptography, multi-factor verification, and actionable alerting.", s_body))
    story.append(Paragraph("<b>How the System Works:</b> Requests pass through HTTP security headers (CSP, X-Frame-Options: DENY, nosniff), a 64 KB body cap, and IP sliding-window rate limiting. Inputs are strictly validated and inspected for SQLi/XSS payloads while all SQLite queries remain parameterized. Passwords are salted (32B CSPRNG) and hashed with memory-hard scrypt (N=16384), verified via hmac.compare_digest(). Failed logins trigger alerts at attempt 3 and auto-lock the account at attempt 5. Optional TOTP 2FA adds a 6-digit verification challenge. Authenticated sessions rotate on login, persist solely as SHA-256 hashes, enforce CSRF checks, and mirror alerts to SIEM JSONL logs.", s_body))

    for fn, cap, note in [
        ("architecture_diagram.png", "Figure 3.1 — AuthGuard System Security Architecture", "Three-tier design: Client Hardening, Security Middleware & Crypto Engine, and SQLite + Alerting."),
        ("auth_flow_diagram.png", "Figure 3.2 — Secure Login & Automated Alerting Decision Flow", "Layered verification pipeline with automated alert generation on every failure branch."),
    ]:
        p = SHOTS / fn
        if p.exists():
            story.append(KeepTogether([_scaled_rl_image(p, usable_w, 3.6 * inch), Paragraph(cap, s_cap), Paragraph(note, s_note)]))

    story.append(Paragraph("Comparison: Weak Login System vs. AuthGuard", s_h2))
    pdf_table(["Security Dimension", "Weak / Vulnerable Login System", "AuthGuard Secure Solution"], COMPARISON_ROWS, [0.23, 0.35, 0.42])
    story.append(Paragraph("<b>Who Will Use the Application:</b> End Users (safe sign-up, login, 2FA, session revocation), Security Administrators (alerts, audit logs, account unlock, SQLite inspection), and Developers/Evaluators (reference implementation with automated test suite).", s_body))

    # ---------------- SECTION 4 ----------------
    pdf_h1("4. Project Features")
    for title, desc in FEATURES:
        story.append(Paragraph(f"&bull;&nbsp;&nbsp;<b>{title}:</b> {desc}", s_bullet))

    # ---------------- SECTION 5 ----------------
    pdf_h1("5. Technology Stack")
    pdf_table(["Layer / Category", "Technology / Library", "Role in AuthGuard"], TECH_STACK, [0.22, 0.33, 0.45])
    story.append(PageBreak())

    # ---------------- SECTION 6 ----------------
    pdf_h1("6. Project Screenshots (Proof of Work)")
    story.append(Paragraph("Real screenshots captured directly from the live running AuthGuard application and automated security verification suite:", s_body))
    for fn, cap, note in SCREENSHOTS:
        p = SHOTS / fn
        if p.exists():
            story.append(KeepTogether([
                _scaled_rl_image(p, usable_w, 3.85 * inch),
                Paragraph(cap, s_cap),
                Paragraph(note, s_note),
            ]))

    # ---------------- SECTION 7 ----------------
    pdf_h1("7. Open Source Repository")
    pdf_callout(
        "GitHub Repository Link (Replace With Your Live URL Before Submitting)",
        f"<b>Repository URL:</b> {META['repo_placeholder']}<br/>"
        f"<b>Tutorial Video:</b> {META['tutorial_link']}",
        bg=GREEN_BG,
        accent=GREEN,
    )
    story.append(Paragraph("&bull;&nbsp;&nbsp;<b>Repository Contents:</b> app.py, authguard/ (backend security engine), static/ (frontend UI), tests/test_security.py, scripts/ (diagrams, screenshots, report generator), docs/ (reports &amp; PNGs), requirements.txt, .gitignore, and README.md.", s_bullet))
    story.append(Paragraph("&bull;&nbsp;&nbsp;<b>Quick Start:</b> Run <b>python app.py</b> and open <b>http://127.0.0.1:8085</b>. Verify defenses anytime with <b>python -m unittest discover -s tests -v</b>.", s_bullet))

    # ---------------- SECTION 8 ----------------
    pdf_h1("8. Future Scope")
    for title, desc in FUTURE_SCOPE:
        story.append(Paragraph(f"&bull;&nbsp;&nbsp;<b>{title}:</b> {desc}", s_bullet))

    # ---------------- APPENDIX A ----------------
    pdf_h1("Appendix A: OWASP Top 10 Alignment &amp; Test Matrix")
    pdf_table(["OWASP Category", "Implemented Mitigation in AuthGuard", "Verification"], OWASP_ROWS, [0.30, 0.52, 0.18])

    doc.build(story, onFirstPage=_pdf_page_chrome, onLaterPages=_pdf_page_chrome)
    print(f"Saved PDF report : {PDF_OUT}")


if __name__ == "__main__":
    build_docx()
    build_pdf()
