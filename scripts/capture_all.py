"""Orchestrate temp AuthGuard server + headless Chrome screenshots + test output image."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from authguard import config
from authguard.database import Database
from authguard.server import create_server

OUT_DIR = ROOT / "docs" / "screenshots"


def render_test_results_image(test_output: str) -> None:
    """Render actual unittest terminal output cleanly as a crisp proof-of-work screenshot."""
    font_path = "C:/Windows/Fonts/consola.ttf"
    if not Path(font_path).exists():
        font_path = "C:/Windows/Fonts/lucon.ttf"
    f_mono = ImageFont.truetype(font_path, 15) if Path(font_path).exists() else ImageFont.load_default()
    f_title = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 18) if Path("C:/Windows/Fonts/segoeuib.ttf").exists() else f_mono

    lines = [
        "PS C:\\CyberSecurityInternship(Swaraj)> python -m unittest discover -s tests -v",
        "",
        *test_output.strip().splitlines(),
    ]
    pad_x, pad_y = 28, 22
    top_bar = 44
    line_h = 25
    max_w = 1520
    img_h = top_bar + pad_y * 2 + line_h * len(lines) + 8
    img = Image.new("RGB", (max_w, img_h), "#0b1220")
    d = ImageDraw.Draw(img)

    # Window chrome bar
    d.rectangle([(0, 0), (max_w, top_bar)], fill="#1e293b")
    for idx, col in enumerate(["#ef4444", "#f59e0b", "#10b981"]):
        d.ellipse((18 + idx * 22, 15, 30 + idx * 22, 27), fill=col)
    d.text((96, 11), "AuthGuard — Automated Security Verification Suite (Terminal Output)", fill="#e2e8f0", font=f_title)

    y = top_bar + pad_y
    for ln in lines:
        color = "#93c5fd" if ln.startswith("PS ") else "#86efac" if (ln.endswith("... ok") or ln == "OK") else "#e2e8f0"
        d.text((pad_x, y), ln, fill=color, font=f_mono)
        y += line_h

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    img.save(OUT_DIR / "09_security_test_results.png", "PNG")
    print("Saved 09_security_test_results.png")


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # Capture actual unittest output
    proc = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    render_test_results_image((proc.stderr or "") + (proc.stdout or ""))

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        config.LOGS_DIR = tmp_path / "logs"
        config.ALERTS_LOG_PATH = config.LOGS_DIR / "security_alerts.jsonl"
        config.NOTIFICATIONS_LOG_PATH = config.LOGS_DIR / "alert_notifications.log"
        config.RATE_LIMIT_MAX_AUTH_REQUESTS = 50

        db = Database(db_path=tmp_path / "demo_capture.db")
        server = create_server(host="127.0.0.1", port=0, db=db, quiet=True)
        port = server.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            subprocess.run(
                ["node", str(ROOT / "scripts" / "capture_screenshots.mjs"), base_url, str(OUT_DIR)],
                cwd=str(ROOT),
                check=True,
                env={**os.environ, "NO_PROXY": "127.0.0.1,localhost"},
            )
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=3)


if __name__ == "__main__":
    main()
