"""Hardened HTTP API and static web server for IRis."""

from __future__ import annotations

import base64
import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import __version__
from .generator import build_cleanroom_bundle
from .hardening import (
    MAX_JSON_BODY_BYTES,
    MAX_UPLOAD_BYTES,
    SECURITY_HEADERS,
    AuditLogger,
    RateLimiter,
    SecurityViolationError,
    sanitize_filename,
)
from .ingestor import ingest_artifact
from .ir_engine import synthesize_ir
from .samples import make_sample_apk, make_sample_elf, make_sample_pe
from .sbom import generate_cyclonedx_sbom
from .security import scan_artifact_security

SAMPLE_LOADERS = {
    "pe": make_sample_pe,
    "elf": make_sample_elf,
    "apk": make_sample_apk,
}


class IRisServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying shared hardening state."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], web_root: Path, log_path: Path) -> None:
        self.web_root = web_root.resolve()
        self.rate_limiter = RateLimiter(max_requests=120, window_seconds=60)
        self.audit = AuditLogger(log_path)
        super().__init__(server_address, IRisRequestHandler)


class IRisRequestHandler(BaseHTTPRequestHandler):
    server: IRisServer  # type: ignore[assignment]
    server_version = "IRis-Hardened/1.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Suppress default stderr noise; security events are recorded in AuditLogger
        return

    def _send_security_headers(self, is_api: bool = True) -> None:
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        if is_api:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self._send_security_headers(is_api=True)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_rate_limit(self) -> bool:
        ip = self.client_address[0] if self.client_address else "unknown"
        allowed, _ = self.server.rate_limiter.allow(ip)
        if not allowed:
            self.server.audit.log("rate_limit_exceeded", ip)
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Rate limit exceeded. Try again shortly."})
            return False
        return True

    def _verify_csrf_and_origin(self) -> bool:
        """Require explicit custom header or matching same-origin Host on state-changing requests."""
        if self.headers.get("X-IRis-Request") != "1":
            ip = self.client_address[0] if self.client_address else "unknown"
            self.server.audit.log("csrf_header_missing", ip, {"path": self.path})
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Missing X-IRis-Request security header."})
            return False
        origin = self.headers.get("Origin")
        host = self.headers.get("Host")
        if origin and host:
            parsed = urlparse(origin)
            if parsed.netloc and parsed.netloc != host:
                ip = self.client_address[0] if self.client_address else "unknown"
                self.server.audit.log("origin_mismatch", ip, {"origin": origin, "host": host})
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Cross-origin POST rejected."})
                return False
        return True

    def _read_json_body(self, max_bytes: int) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length")
        if not raw_len or not raw_len.isdigit():
            raise SecurityViolationError("Valid Content-Length header is required.")
        length = int(raw_len)
        if length <= 0 or length > max_bytes:
            raise SecurityViolationError(f"Request body size {length} outside allowed bounds (1..{max_bytes}).")
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise SecurityViolationError("Malformed JSON payload.") from exc
        if not isinstance(parsed, dict):
            raise SecurityViolationError("JSON root must be an object.")
        return parsed

    def _extract_artifact_from_payload(self, payload: dict[str, Any]) -> tuple[str, bytes]:
        sample_key = payload.get("sample")
        if isinstance(sample_key, str) and sample_key.lower() in SAMPLE_LOADERS:
            return SAMPLE_LOADERS[sample_key.lower()]()

        b64 = payload.get("content_b64")
        if not isinstance(b64, str) or not b64:
            raise SecurityViolationError("Provide either 'sample' (pe/elf/apk) or 'content_b64'.")
        try:
            data = base64.b64decode(b64, validate=True)
        except Exception as exc:
            raise SecurityViolationError("Invalid base64 artifact encoding.") from exc
        if len(data) > MAX_UPLOAD_BYTES:
            raise SecurityViolationError("Decoded artifact exceeds maximum size limit.")
        filename = sanitize_filename(str(payload.get("filename", "uploaded.bin")))
        return filename, data

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_rate_limit():
            return

        parsed_path = urlparse(self.path).path
        if parsed_path == "/api/health":
            chain_ok, count = self.server.audit.verify_chain()
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "IRis",
                    "version": __version__,
                    "audit_chain_valid": chain_ok,
                    "audit_events": count,
                },
            )
            return

        if parsed_path == "/api/hardening":
            chain_ok, count = self.server.audit.verify_chain()
            self._send_json(
                HTTPStatus.OK,
                {
                    "controls": [
                        {"name": "Content-Security-Policy", "status": "enforced", "detail": "Strict script-src 'self', object-src 'none'"},
                        {"name": "CSRF & Origin Guard", "status": "enforced", "detail": "X-IRis-Request + Host/Origin match"},
                        {"name": "Zip-Slip & Zip-Bomb Guard", "status": "enforced", "detail": "Path traversal & compression ratio <= 100x"},
                        {"name": "Rate Limiter", "status": "enforced", "detail": "120 req/min sliding window per IP"},
                        {"name": "Clean-Room Compliance Policy", "status": "enforced", "detail": "Blocks DRM bypass / keygen / malware directives"},
                        {"name": "Tamper-Evident Audit Log", "status": "valid" if chain_ok else "alert", "detail": f"{count} hash-chained events"},
                    ]
                },
            )
            return

        self._serve_static(parsed_path)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_rate_limit() or not self._verify_csrf_and_origin():
            return

        ip = self.client_address[0] if self.client_address else "unknown"
        parsed_path = urlparse(self.path).path

        try:
            # Allow larger JSON for base64-encoded binaries (up to ~70 MB)
            max_body = MAX_UPLOAD_BYTES * 2 if parsed_path in {"/api/analyze", "/api/export"} else MAX_JSON_BODY_BYTES
            payload = self._read_json_body(max_body)
            filename, data = self._extract_artifact_from_payload(payload)
            brief = payload.get("brief") if isinstance(payload.get("brief"), dict) else {}

            ingestion = ingest_artifact(data, filename)
            sec = scan_artifact_security(ingestion)
            ir = synthesize_ir(ingestion, sec, brief)
            sbom = generate_cyclonedx_sbom(ir["app_name"], ingestion, ir["targets"])

            if parsed_path == "/api/analyze":
                self.server.audit.log(
                    "artifact_analyzed",
                    ip,
                    {"filename": ingestion["filename"], "sha256": ingestion["sha256"], "posture": sec["posture"]},
                )
                self._send_json(
                    HTTPStatus.OK,
                    {"ingestion": ingestion, "security": sec, "ir": ir, "sbom": sbom},
                )
                return

            if parsed_path == "/api/export":
                bundle = build_cleanroom_bundle(ir, ingestion, sec)
                out_name = sanitize_filename(f"{ir['app_name']}-cleanroom.zip", "iris-cleanroom.zip")
                self.server.audit.log(
                    "bundle_exported",
                    ip,
                    {"app_name": ir["app_name"], "ir_hash": ir["ir_hash"], "bytes": len(bundle)},
                )
                self.send_response(HTTPStatus.OK)
                self._send_security_headers(is_api=True)
                self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{out_name}"')
                self.send_header("Content-Length", str(len(bundle)))
                self.end_headers()
                self.wfile.write(bundle)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint."})
        except SecurityViolationError as exc:
            self.server.audit.log("security_violation", ip, {"path": parsed_path, "reason": str(exc)})
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self.server.audit.log("server_error", ip, {"path": parsed_path, "error": type(exc).__name__})
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Internal processing error."})

    def _serve_static(self, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        candidate = (self.server.web_root / rel).resolve()
        if not candidate.is_relative_to(self.server.web_root) or not candidate.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            return

        mime, _ = mimetypes.guess_type(str(candidate))
        content = candidate.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(is_api=False)
        self.send_header("Content-Type", mime or "application/octet-stream")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)


def run_server(host: str = "127.0.0.1", port: int = 8420) -> None:
    root_dir = Path(__file__).resolve().parent.parent
    web_root = root_dir / "web"
    log_path = root_dir / "logs" / "security_audit.jsonl"
    srv = IRisServer((host, port), web_root=web_root, log_path=log_path)
    print(f"IRis Hardened Platform listening on http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down IRis cleanly.")
    finally:
        srv.server_close()
