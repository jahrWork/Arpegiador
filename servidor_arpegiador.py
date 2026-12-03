#!/usr/bin/env python3
"""Servidor local ligero para CK61 ARP con guardado automatico en patrones.json."""

import argparse
import http.server
import json
import os
import re
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PATTERNS_FILE = BASE_DIR / "patrones.json"
HTML_FILE = BASE_DIR / "index.html"
DEFAULT_PORT = 8765

EMBEDDED_RE = re.compile(
    r'(<script\s+id="embeddedPatterns"\s+type="application/json">)(.*?)(</script>)',
    re.DOTALL,
)


def default_payload():
    return {
        "version": 1,
        "updatedAt": 0,
        "activeUserPatternId": None,
        "targetLiveSet": None,
        "userPatterns": [],
    }


def write_text_safe(target: Path, text: str) -> None:
    tmp = target.with_name(f".{target.name}.{os.getpid()}.tmp")
    try:
        tmp.write_text(text, encoding="utf-8")
        os.replace(tmp, target)
    except OSError:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        target.write_text(text, encoding="utf-8")


def read_patterns_payload() -> dict:
    if not PATTERNS_FILE.exists():
        data = default_payload()
        write_text_safe(PATTERNS_FILE, json.dumps(data, indent=2, ensure_ascii=False) + "\n")
        return data

    try:
        raw = PATTERNS_FILE.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            data = default_payload()
    except Exception:
        data = default_payload()

    if not isinstance(data.get("userPatterns"), list):
        data["userPatterns"] = []

    try:
        mtime_ms = int(PATTERNS_FILE.stat().st_mtime * 1000)
    except OSError:
        mtime_ms = 0

    stored_ts = data.get("updatedAt")
    if not isinstance(stored_ts, (int, float)):
        stored_ts = 0
    if mtime_ms > stored_ts:
        data["updatedAt"] = mtime_ms

    data.setdefault("version", 1)
    data.setdefault("activeUserPatternId", None)
    data.setdefault("targetLiveSet", None)
    return data


def sync_embedded_html(payload: dict) -> bool:
    if not HTML_FILE.exists():
        return False
    html_text = HTML_FILE.read_text(encoding="utf-8")
    if not EMBEDDED_RE.search(html_text):
        return False

    compact_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).replace("</", "<\\/")
    updated_html = EMBEDDED_RE.sub(
        lambda m: f"{m.group(1)}{compact_json}{m.group(3)}",
        html_text,
        count=1,
    )
    if updated_html != html_text:
        write_text_safe(HTML_FILE, updated_html)
    return True


class ArpHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def log_message(self, format, *args):
        # Mantener la consola limpia salvo errores
        pass

    def send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self):
        if self.path in ("/", "/index.html", "/patrones.json"):
            self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self):
        clean_path = self.path.split("?", 1)[0]
        if clean_path == "/":
            self.send_response(302)
            self.send_header("Location", "/index.html")
            self.end_headers()
            return
        if clean_path == "/api/ping":
            self.send_json(200, {"ok": True, "app": "ck61-arp"})
            return
        if clean_path == "/api/patterns":
            self.send_json(200, read_patterns_payload())
            return
        super().do_GET()

    def do_POST(self):
        clean_path = self.path.split("?", 1)[0]
        if clean_path != "/api/patterns":
            self.send_json(404, {"ok": False, "error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"ok": False, "error": "Invalid Content-Length"})
            return

        if length <= 0 or length > 2 * 1024 * 1024:
            self.send_json(400, {"ok": False, "error": "Invalid body size"})
            return

        try:
            raw = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw)
        except Exception as exc:
            self.send_json(400, {"ok": False, "error": f"Invalid JSON: {exc}"})
            return

        if not isinstance(payload, dict) or not isinstance(payload.get("userPatterns"), list):
            self.send_json(400, {"ok": False, "error": "userPatterns must be a list"})
            return

        now_ms = int(time.time() * 1000)
        incoming_ts = payload.get("updatedAt")
        if isinstance(incoming_ts, (int, float)) and incoming_ts > 0:
            updated_at = max(int(incoming_ts), now_ms)
        else:
            updated_at = now_ms

        target_ls = payload.get("targetLiveSet")
        if isinstance(target_ls, dict) and isinstance(target_ls.get("pc"), int):
            clean_ls = {
                "msb": target_ls.get("msb") if isinstance(target_ls.get("msb"), int) else None,
                "lsb": target_ls.get("lsb") if isinstance(target_ls.get("lsb"), int) else None,
                "pc": target_ls["pc"],
            }
        else:
            clean_ls = None

        normalized = {
            "version": 1,
            "updatedAt": updated_at,
            "activeUserPatternId": payload.get("activeUserPatternId")
            if isinstance(payload.get("activeUserPatternId"), str)
            else None,
            "targetLiveSet": clean_ls,
            "userPatterns": payload["userPatterns"],
        }

        try:
            write_text_safe(
                PATTERNS_FILE,
                json.dumps(normalized, indent=2, ensure_ascii=False) + "\n",
            )
            synced_html = sync_embedded_html(normalized)
        except Exception as exc:
            self.send_json(500, {"ok": False, "error": str(exc)})
            return

        self.send_json(200, {"ok": True, "updatedAt": updated_at, "syncedHtml": synced_html})


def ping_existing(port: int) -> bool:
    url = f"http://127.0.0.1:{port}/api/ping"
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=0.8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("ok") and data.get("app") == "ck61-arp")
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(description="Servidor local CK61 ARP")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()

    app_url = f"http://localhost:{args.port}/index.html"

    if ping_existing(args.port):
        print(f"CK61 ARP ya esta en marcha en {app_url}")
        if not args.no_browser:
            webbrowser.open(app_url)
        return

    read_patterns_payload()

    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), ArpHandler)
    except OSError as exc:
        print(f"No se pudo abrir el puerto {args.port}: {exc}", file=sys.stderr)
        sys.exit(1)

    print("============================================================")
    print("  CK61 ARP - Servidor de sincronizacion Dropbox activo")
    print(f"  URL:  {app_url}")
    print(f"  JSON: {PATTERNS_FILE}")
    print("  Deja esta ventana abierta mientras tocas para auto-guardar.")
    print("  Pulsa Ctrl+C o cierra la ventana para detenerlo.")
    print("============================================================")

    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(app_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
