"""
launcher.py
User-friendly desktop launcher for Sentinel AI (source or PyInstaller .exe).

- Finds a free local port (starting at 8000)
- Starts the FastAPI backend on 127.0.0.1 only (never exposed to public Wi-Fi by default)
- Waits until /api/health responds, then opens your default web browser automatically
"""

import argparse
import socket
import sys
import threading
import time
import urllib.request
import webbrowser

import uvicorn


def find_free_port(preferred: int = 8000, host: str = "127.0.0.1", tries: int = 20) -> int:
    """Return `preferred` if available, otherwise the next open local port."""
    for port in range(preferred, preferred + tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"Could not find an open local port near {preferred}.")


def wait_for_server(url: str, timeout_seconds: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Sentinel AI Desktop Launcher")
    parser.add_argument("--port", type=int, default=8000, help="Preferred local port (default: 8000)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser window automatically")
    parser.add_argument("--health-check", action="store_true", help="Start briefly, verify /api/health, and exit (for testing)")
    args = parser.parse_args()

    from api.server import app

    host = "127.0.0.1"
    port = find_free_port(preferred=args.port, host=host)
    url = f"http://{host}:{port}"
    health_url = f"{url}/api/health"

    print("=" * 60)
    print("  SENTINEL AI -- Device Health, Security & Repair")
    print(f"  Dashboard URL : {url}")
    print("  Local-Only    : Bound to 127.0.0.1 for your privacy")
    print("  Press Ctrl+C to close Sentinel AI.")
    print("=" * 60)

    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)

    if args.health_check:
        t = threading.Thread(target=server.run, daemon=True)
        t.start()
        ok = wait_for_server(health_url, timeout_seconds=10.0)
        server.should_exit = True
        t.join(timeout=3.0)
        print("HEALTH CHECK:", "OK" if ok else "FAILED")
        return 0 if ok else 1

    if not args.no_browser:
        def open_when_ready() -> None:
            if wait_for_server(health_url, timeout_seconds=12.0):
                webbrowser.open(url)
        threading.Thread(target=open_when_ready, daemon=True).start()

    try:
        server.run()
    except KeyboardInterrupt:
        print("\nSentinel AI stopped safely.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
