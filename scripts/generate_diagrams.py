"""Generate crisp Architecture and Authentication Flow diagrams using Pillow."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

OUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "screenshots"


def _font(size: int, bold: bool = False):
    candidates = (
        [
            "C:/Windows/Fonts/segoeuib.ttf",
            "C:/Windows/Fonts/arialbd.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
        if bold
        else [
            "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arial.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    )
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def _round_box(draw: ImageDraw.ImageDraw, xy, fill, outline, radius=14, width=2):
    draw.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=width)


def _arrow_right(draw, x1, y, x2, color="#334155", width=3):
    draw.line([(x1, y), (x2 - 8, y)], fill=color, width=width)
    draw.polygon([(x2, y), (x2 - 12, y - 7), (x2 - 12, y + 7)], fill=color)


def _arrow_down(draw, x, y1, y2, color="#334155", width=3):
    draw.line([(x, y1), (x, y2 - 8)], fill=color, width=width)
    draw.polygon([(x, y2), (x - 7, y2 - 12), (x + 7, y2 - 12)], fill=color)


def draw_architecture():
    w, h = 1580, 820
    img = Image.new("RGB", (w, h), "#f8fafc")
    d = ImageDraw.Draw(img)

    f_title = _font(32, True)
    f_sub = _font(17, False)
    f_hdr = _font(19, True)
    f_body = _font(15, False)
    f_small = _font(13, True)

    # Header bar
    d.rectangle([(0, 0), (w, 108)], fill="#0b1220")
    d.text((54, 24), "AuthGuard — System Security Architecture", fill="#ffffff", font=f_title)
    d.text((54, 66), "Defense-in-depth web authentication pipeline protecting login, sessions, storage, and real-time alerting", fill="#93c5fd", font=f_sub)

    # Column 1: Client Layer
    _round_box(d, (46, 152, 340, 740), "#ffffff", "#cbd5e1", 16, 2)
    d.rounded_rectangle((46, 152, 340, 206), radius=16, fill="#1e3a8a")
    d.rectangle((46, 186, 340, 206), fill="#1e3a8a")
    d.text((70, 167), "1. CLIENT LAYER", fill="#ffffff", font=f_small)

    boxes_c1 = [
        ("Web Browser UI", ["Semantic HTML5 & CSS3", "Zero inline JS (CSP safe)", "XSS-safe textContent DOM"]),
        ("Interactive Controls", ["Live Password Meter", "Policy Checklist & Entropy", "TOTP 2FA Input Step"]),
        ("Browser Security", ["HttpOnly Session Cookie", "SameSite=Strict Attribute", "X-CSRF-Token Header"]),
    ]
    y = 232
    for title, lines in boxes_c1:
        _round_box(d, (68, y, 318, y + 132), "#eff6ff", "#93c5fd", 12, 2)
        d.text((84, y + 14), title, fill="#1e3a8a", font=f_hdr)
        for idx, ln in enumerate(lines):
            d.text((84, y + 48 + idx * 24), f"•  {ln}", fill="#334155", font=f_body)
        y += 162

    # Column 2: Security Middleware & API Layer
    _round_box(d, (412, 152, 816, 740), "#ffffff", "#cbd5e1", 16, 2)
    d.rounded_rectangle((412, 152, 816, 206), radius=16, fill="#0f766e")
    d.rectangle((412, 186, 816, 206), fill="#0f766e")
    d.text((436, 167), "2. SECURITY MIDDLEWARE & REST API", fill="#ffffff", font=f_small)

    boxes_c2 = [
        ("Request Guardrails", ["HTTP Security Headers (CSP, DENY)", "IP Sliding-Window Rate Limiter (429)", "64 KB Body Cap & Safe Static Paths"]),
        ("Input Validation & Detection", ["Strict Regex & Length Checks", "SQLi / XSS Pattern Alert Detector", "Generic Error Messages (Anti-Enum)"]),
        ("Auth & Crypto Engine", ["Salted scrypt KDF (N=16384, 32B salt)", "Constant-Time Verify (hmac.compare_digest)", "RFC 6238 TOTP 2FA + 5-Fail Lockout"]),
        ("Session & RBAC Layer", ["256-bit CSPRNG Tokens (SHA-256 stored)", "CSRF Token Verification + Rotation", "User vs. Admin Role Access Control"]),
    ]
    y = 228
    for title, lines in boxes_c2:
        _round_box(d, (434, y, 794, y + 114), "#f0fdfa", "#5eead4", 12, 2)
        d.text((450, y + 10), title, fill="#115e59", font=f_hdr)
        for idx, ln in enumerate(lines):
            d.text((450, y + 40 + idx * 22), f"•  {ln}", fill="#334155", font=f_body)
        y += 126

    # Column 3: Data & Alerting Layer
    _round_box(d, (888, 152, 1534, 740), "#ffffff", "#cbd5e1", 16, 2)
    d.rounded_rectangle((888, 152, 1534, 206), radius=16, fill="#0b1220")
    d.rectangle((888, 186, 1534, 206), fill="#0b1220")
    d.text((912, 167), "3. PERSISTENCE, ALERTING & SIEM LAYER", fill="#ffffff", font=f_small)

    # SQLite DB box
    _round_box(d, (914, 232, 1508, 466), "#f8fafc", "#94a3b8", 12, 2)
    d.text((934, 248), "SQLite 3 Database (WAL Mode, Parameterized SQL)", fill="#0f172a", font=f_hdr)
    tables = [
        ("users", "salted scrypt hashes, role, 2FA, lockout state"),
        ("sessions", "SHA-256 token hashes, CSRF hashes, expiry"),
        ("mfa_challenges", "short-lived 2FA login verification tokens"),
        ("security_alerts", "severity-tagged threat events (INFO–CRITICAL)"),
        ("audit_logs", "complete authentication & admin event trail"),
        ("rate_limits", "per-IP sliding-window request counters"),
    ]
    ty = 286
    for tname, tdesc in tables:
        d.rounded_rectangle((934, ty, 1076, ty + 24), radius=6, fill="#e2e8f0")
        d.text((944, ty + 4), tname, fill="#0f172a", font=f_small)
        d.text((1092, ty + 4), tdesc, fill="#475569", font=f_body)
        ty += 29

    # Real-time Alerts box
    _round_box(d, (914, 492, 1508, 708), "#fef2f2", "#fca5a5", 12, 2)
    d.text((934, 508), "Real-Time Alert Dispatcher & Monitoring", fill="#991b1b", font=f_hdr)
    alerts_items = [
        ("In-App SOC Console", "Live severity feed (CRITICAL / HIGH / MEDIUM / LOW)"),
        ("SIEM JSONL Stream", "logs/security_alerts.jsonl (structured export)"),
        ("Notification Log", "logs/alert_notifications.log (email/webhook sim)"),
        ("Triggers Monitored", "Brute-force, Lockout, SQLi/XSS, CSRF, 429, New IP"),
    ]
    ay = 548
    for label, desc in alerts_items:
        d.text((934, ay), f"•  {label}:", fill="#7f1d1d", font=f_small)
        d.text((1114, ay - 1), desc, fill="#334155", font=f_body)
        ay += 36

    # Arrows between layers
    _arrow_right(d, 342, 420, 410, "#1e3a8a", 4)
    d.text((346, 392), "HTTPS", fill="#1e3a8a", font=f_small)
    _arrow_right(d, 818, 350, 886, "#0f766e", 4)
    d.text((830, 322), "SQL", fill="#0f766e", font=f_small)
    _arrow_right(d, 818, 600, 886, "#dc2626", 4)
    d.text((822, 572), "Alerts", fill="#dc2626", font=f_small)

    # Footer
    d.text((54, 766), "AuthGuard v1.0  •  Cyber Security Internship Final Project  •  Aligned with OWASP Top 10 A07:2021 & NIST SP 800-63B", fill="#64748b", font=f_body)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    img.save(OUT_DIR / "architecture_diagram.png", "PNG")


def draw_auth_flow():
    w, h = 1500, 560
    img = Image.new("RGB", (w, h), "#f8fafc")
    d = ImageDraw.Draw(img)

    f_title = _font(30, True)
    f_sub = _font(16, False)
    f_hdr = _font(17, True)
    f_body = _font(13, False)
    f_badge = _font(12, True)

    d.rectangle([(0, 0), (w, 96)], fill="#0b1220")
    d.text((50, 20), "AuthGuard — Secure Login & Alerting Decision Flow", fill="#ffffff", font=f_title)
    d.text((50, 59), "Every login attempt traverses layered validation, rate limiting, cryptographic verification, and automated threat alerting", fill="#93c5fd", font=f_sub)

    steps = [
        ("1", "Rate Limit\nCheck", "IP sliding window\n20 req / 60s", "#dbeafe", "#1d4ed8", "429 + HIGH Alert"),
        ("2", "Input & Attack\nValidation", "Sanitize, SQLi/XSS\npattern check", "#e0f2fe", "#0369a1", "401 + CRITICAL Alert"),
        ("3", "Lockout\nCheck", "5 failed tries →\n15 min lock", "#fef3c7", "#b45309", "423 LOCKED Logged"),
        ("4", "scrypt Verify\n(Const-Time)", "Salted KDF check\n+ dummy shield", "#f3e8ff", "#7e22ce", "Fail++ / HIGH / Lock"),
        ("5", "TOTP 2FA\n(If Enabled)", "RFC 6238 6-digit\nauthenticator code", "#dcfce7", "#15803d", "MFA Fail Alert"),
        ("6", "Session Issued\n& Audit Log", "SHA-256 token hash\nHttpOnly + CSRF", "#0f172a", "#0f172a", "New-IP LOW Alert"),
    ]

    sx = 44
    bw, bh = 208, 178
    by = 170
    gap = 32
    for i, (num, title, desc, bg, accent, branch) in enumerate(steps):
        dark = i == 5
        _round_box(d, (sx, by, sx + bw, by + bh), bg, accent, 14, 2)
        d.ellipse((sx + 14, by + 14, sx + 48, by + 48), fill="#2563eb" if dark else accent)
        d.text((sx + 25, by + 19), num, fill="#ffffff", font=f_hdr)
        d.text((sx + 58, by + 16), title, fill="#ffffff" if dark else "#0f172a", font=f_hdr)
        d.text((sx + 18, by + 96), desc, fill="#cbd5e1" if dark else "#334155", font=f_body)

        # Down branch for fail/alert
        cx = sx + bw // 2
        _arrow_down(d, cx, by + bh + 2, by + bh + 54, "#dc2626" if i < 5 else "#0284c7", 3)
        pill_bg = "#fef2f2" if i < 5 else "#e0f2fe"
        pill_fg = "#991b1b" if i < 5 else "#0369a1"
        pill_bd = "#fca5a5" if i < 5 else "#7dd3fc"
        _round_box(d, (sx + 6, by + bh + 56, sx + bw - 6, by + bh + 106), pill_bg, pill_bd, 10, 2)
        d.text((sx + 20, by + bh + 72), branch, fill=pill_fg, font=f_badge)

        if i < len(steps) - 1:
            _arrow_right(d, sx + bw + 2, by + bh // 2, sx + bw + gap - 2, "#334155", 3)
        sx += bw + gap

    # Bottom SIEM bar
    _round_box(d, (44, 480, w - 44, 532), "#0f172a", "#0f172a", 10, 1)
    d.text((70, 496), "ALL DECISIONS & SECURITY ALERTS PERSISTED TO  →  SQLite (audit_logs + security_alerts)   |   SIEM JSONL (logs/security_alerts.jsonl)   |   SOC Dashboard", fill="#e2e8f0", font=f_badge)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    img.save(OUT_DIR / "auth_flow_diagram.png", "PNG")


if __name__ == "__main__":
    draw_architecture()
    draw_auth_flow()
    print(f"Diagrams saved to {OUT_DIR}")
