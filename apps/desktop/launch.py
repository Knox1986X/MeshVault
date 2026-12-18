#!/usr/bin/env python3
"""VaultX desktop launcher for Linux (Zorin OS and others).

Serves the built web UI on a random loopback port (a trustworthy secure
context, so WebCrypto works) and opens it in a native window via pywebview.

Usage:
    npm run build -w @vaultx/web     # once, produces apps/web/dist
    pip install -r requirements.txt  # once
    python3 launch.py

No data ever leaves the machine: the window shows a local static build and
all vault data lives in the app's IndexedDB.
"""
from __future__ import annotations

import functools
import http.server
import random
import socket
import threading
from pathlib import Path

DIST = Path(__file__).resolve().parent.parent / "web" / "dist"
INDEX = DIST / "index.html"


class VaultXHandler(http.server.SimpleHTTPRequestHandler):
    """Static handler rooted at apps/web/dist with sane security headers."""

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # App is fully self-contained; block any accidental third-party fetch.
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: blob:; media-src 'self' blob:; "
            "connect-src 'self'; font-src 'self' data:; object-src 'none'; "
            "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        )
        super().end_headers()

    def log_message(self, *args: object) -> None:  # quiet
        pass


def pick_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def serve() -> str:
    if not INDEX.is_file():
        raise SystemExit(
            f"Not found: {INDEX}\n"
            "Build the web app first:  npm run build -w @vaultx/web"
        )
    handler = functools.partial(VaultXHandler, directory=str(DIST))
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", pick_port()), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    return f"http://127.0.0.1:{port}/index.html"


def main() -> None:
    url = serve()
    try:
        import webview  # pywebview
    except ImportError:
        raise SystemExit(
            "pywebview is not installed.\n"
            "  pip install -r requirements.txt\n"
            "(Zorin/Ubuntu GTK backend: sudo apt install python3-gi "
            "gir1.2-webkit2-4.1)"
        )

    webview.create_window(
        "VaultX",
        url,
        width=1280,
        height=840,
        min_size=(760, 520),
        background_color="#0e1116",
        text_select=True,
    )
    # debug=False: no devtools in the release window
    webview.start(debug=False)


if __name__ == "__main__":
    main()
