"""AuthGuard — Secure Authentication & Alerting System entrypoint."""

from __future__ import annotations

import os
import sys

from authguard import config
from authguard.server import create_server


def main() -> None:
    host = os.environ.get("AUTHGUARD_HOST", config.HOST)
    port = int(os.environ.get("AUTHGUARD_PORT", str(config.PORT)))
    server = create_server(host=host, port=port)
    print("=" * 64)
    print("  AuthGuard — Authentication Security & Alerting System v1.0.0")
    print("=" * 64)
    print(f"  Web UI & API  : http://{host}:{port}")
    print(f"  SQLite DB     : {config.DB_PATH}")
    print(f"  SIEM Alerts   : {config.ALERTS_LOG_PATH}")
    print("-" * 64)
    if config.SEED_DEMO_DATA:
        print("  Demo Admin    : admin@authguard.local  / Admin@Guard2026!")
        print("  Demo User     : swaraj@authguard.local / Swaraj@Sec2026!")
    print("  Press Ctrl+C to stop the server.")
    print("=" * 64)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[AuthGuard] Shutting down cleanly...")
    finally:
        server.server_close()


if __name__ == "__main__":
    sys.exit(main() or 0)
