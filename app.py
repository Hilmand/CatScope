#!/usr/bin/env python3
"""CatScope local catalogue viewer. Python 3.9+; standard library only."""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import socket
import threading
import webbrowser
import zipfile
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

ROOT = Path(__file__).resolve().parent
WEB_ROOT = ROOT / "app" / "static"
DATA_ROOT = ROOT / "output"
DATASETS = {
    "exe": ("catscope-executables.csv.zip", "Executable files"),
    "dll": ("catscope-dlls.csv.zip", "Dynamic-link libraries"),
    "com": ("catscope-com-objects.json.zip", "COM objects"),
}
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml; charset=utf-8", ".ico": "image/x-icon"}


def _read_csv_archive(filename: str) -> list[dict]:
    archive = DATA_ROOT / filename
    with zipfile.ZipFile(archive) as zf:
        member = next((n for n in zf.namelist() if n.lower().endswith(".csv")), None)
        if not member:
            return []
        with zf.open(member) as raw:
            text = io.TextIOWrapper(raw, encoding="utf-8-sig", newline="")
            return list(csv.DictReader(text))


def _read_com_archive(filename: str) -> list[dict]:
    archive = DATA_ROOT / filename
    with zipfile.ZipFile(archive) as zf:
        member = next((n for n in zf.namelist() if n.lower().endswith(".json")), None)
        if not member:
            return []
        with zf.open(member) as raw:
            data = json.load(io.TextIOWrapper(raw, encoding="utf-8-sig"))
    rows = []
    for clsid, item in data.items():
        if clsid == "comment" or not isinstance(item, dict):
            continue
        registry = item.get("Registry", {})
        inproc = registry.get("InprocServer32", {}) if isinstance(registry, dict) else {}
        local = registry.get("LocalServer32", {}) if isinstance(registry, dict) else {}
        instance = item.get("Instance", {})
        rows.append({
            "file_name": str(item.get("(default)") or clsid),
            "clsid": clsid,
            "meta_description": str(item.get("(default)") or ""),
            "file_path": str(inproc.get("(default)") or local.get("(default)") or ""),
            "registry": json.dumps(registry, ensure_ascii=False),
            "instance": json.dumps(instance, ensure_ascii=False),
            "signature_status_message": "Not assessed in this COM catalogue",
        })
    return rows


@lru_cache(maxsize=3)
def records_for(kind: str) -> tuple[dict, ...]:
    if kind not in DATASETS:
        raise ValueError("Unknown catalogue type")
    archive, _ = DATASETS[kind]
    rows = _read_com_archive(archive) if kind == "com" else _read_csv_archive(archive)
    return tuple(rows)


def _signature_bucket(row: dict) -> str:
    text = str(row.get("signature_status_message") or "").casefold()
    code = str(row.get("signature_status") or "").strip()
    if "unsigned" in text or "not signed" in text or "invalid" in text or code not in ("", "0"):
        return "other"
    if "verified" in text or ("signed" in text and "unsigned" not in text) or code == "0":
        return "signed"
    return "unknown"


class Handler(BaseHTTPRequestHandler):
    server_version = "CatScopeLocal/1.0"
    sys_version = ""

    def log_message(self, fmt, *args):
        print("[CatScope] " + (fmt % args))

    def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False).encode("utf-8"))

    def do_GET(self):
        host = (self.headers.get("Host") or "").lower()
        hostname = host.rsplit(":", 1)[0] if ":" in host and not host.startswith("[") else host
        if hostname not in ("127.0.0.1", "localhost", "[::1]", "::1"):
            self._json(403, {"error": "CatScope accepts requests only from localhost."})
            return
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        params = parse_qs(parsed.query)
        try:
            if path == "/api/stats":
                stats = {k: {"count": len(records_for(k)), "label": label} for k, (_, label) in DATASETS.items()}
                self._json(200, {"brand": "CatScope", "dataDate": "2021-01", "stats": stats,
                                 "notice": "Bundled historical snapshot. Signature and scan fields are not live verdicts."})
                return
            if path == "/api/search":
                kind = params.get("type", ["exe"])[0].lower()
                if kind not in DATASETS:
                    self._json(400, {"error": "type must be exe, dll, or com"})
                    return
                q = params.get("q", [""])[0].strip().casefold()[:300]
                sig = params.get("signature", ["all"])[0]
                page = max(1, min(100000, int(params.get("page", ["1"])[0])))
                page_size = max(5, min(100, int(params.get("page_size", ["25"])[0])))
                matched = []
                searchable = ("file_name", "file_path", "meta_description", "meta_company_name", "meta_product_name", "hash_md5", "hash_sha1", "hash_sha256", "hash_sha384", "hash_sha512", "hash_ssdeep", "hash_imp", "hash_pesha1", "hash_pe256", "clsid", "signature_subject", "signature_issuer")
                for row in records_for(kind):
                    if sig != "all" and _signature_bucket(row) != sig:
                        continue
                    if q and not any(q in str(row.get(key) or "").casefold() for key in searchable):
                        continue
                    matched.append(row)
                matched.sort(key=lambda r: str(r.get("file_name") or r.get("clsid") or "").casefold())
                total = len(matched)
                start = (page - 1) * page_size
                self._json(200, {"type": kind, "total": total, "page": page, "pageSize": page_size,
                                 "records": matched[start:start + page_size]})
                return
            if path.startswith("/downloads/"):
                name = path.rsplit("/", 1)[-1]
                allowed = {f for f, _ in DATASETS.values()}
                allowed.update(("catscope-executables.json.zip", "catscope-dlls.json.zip"))
                if name not in allowed:
                    self._json(404, {"error": "Download not found"})
                    return
                candidate = (DATA_ROOT / name).resolve()
                if candidate.parent != DATA_ROOT.resolve() or not candidate.is_file():
                    self._json(404, {"error": "Download not found"})
                    return
                body = candidate.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/" or path == "/index.html":
                target = WEB_ROOT / "index.html"
            else:
                safe = Path(path.lstrip("/"))
                target = (WEB_ROOT / safe).resolve()
                if WEB_ROOT.resolve() not in target.parents:
                    self._json(404, {"error": "Not found"})
                    return
            if not target.is_file():
                self._json(404, {"error": "Not found"})
                return
            self._send(200, target.read_bytes(), MIME.get(target.suffix, "application/octet-stream"))
        except (ValueError, OverflowError) as exc:
            self._json(400, {"error": str(exc) or "Invalid query"})
        except (OSError, zipfile.BadZipFile, json.JSONDecodeError, csv.Error) as exc:
            self._json(500, {"error": "Could not read a bundled catalogue. Check the output/ files."})
            print(f"[CatScope] data error: {exc}")


def main():
    parser = argparse.ArgumentParser(description="Run the CatScope catalogue on this computer.")
    parser.add_argument("--port", type=int, default=8765, help="Local port (default: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    url = f"http://127.0.0.1:{args.port}/"
    print("CatScope local catalogue is ready.")
    print(f"Open {url} in your browser. Data remains on this computer; press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.7, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping CatScope.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
