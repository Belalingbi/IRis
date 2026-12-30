"""Application hardening, cybersecurity controls, and tamper-evident audit logging."""

from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import zipfile
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

# Hard limits to mitigate DoS / resource exhaustion
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB
MAX_JSON_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_ARCHIVE_ENTRIES = 2000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_COMPRESSION_RATIO = 100.0
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


class SecurityViolationError(ValueError):
    """Raised when an input violates security or hardening policies."""


def sanitize_filename(filename: str, fallback: str = "artifact.bin") -> str:
    """Strip directory components and unsafe characters from a user-supplied filename."""
    if not filename or not isinstance(filename, str):
        return fallback
    base = Path(filename).name
    cleaned = SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    if not cleaned or cleaned in {".", ".."}:
        return fallback
    return cleaned[:128]


def validate_app_name(name: str, fallback: str = "IRisApp") -> str:
    """Validate and normalize a rebranded application name."""
    if not isinstance(name, str):
        return fallback
    stripped = name.strip()
    if not stripped or not SAFE_IDENTIFIER_RE.match(stripped):
        raise SecurityViolationError(
            "Application name must be 1-64 characters (alphanumeric, space, _, ., -)."
        )
    return stripped


def validate_hex_color(color: str, fallback: str = "#00E5FF") -> str:
    """Validate a 6-digit hex color code to prevent CSS/HTML injection."""
    if not isinstance(color, str):
        return fallback
    c = color.strip()
    if not HEX_COLOR_RE.match(c):
        raise SecurityViolationError(f"Invalid hex color: {color!r}")
    return c.upper()


def inspect_zip_safety(zf: zipfile.ZipFile) -> dict[str, Any]:
    """Verify a ZIP/APK/AAB archive against Zip-Slip (path traversal) and Zip-Bomb attacks."""
    infos = zf.infolist()
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise SecurityViolationError(
            f"Archive exceeds maximum entry count ({len(infos)} > {MAX_ARCHIVE_ENTRIES})."
        )

    total_uncompressed = 0
    total_compressed = 0
    safe_entries: list[str] = []

    for info in infos:
        # Path traversal / Zip-Slip check
        normalized = info.filename.replace("\\", "/")
        if normalized.startswith("/") or ".." in PurePosixParts(normalized):
            raise SecurityViolationError(
                f"Zip-Slip path traversal detected in archive entry: {info.filename!r}"
            )
        if info.file_size < 0 or info.compress_size < 0:
            raise SecurityViolationError("Negative archive entry size detected.")

        total_uncompressed += info.file_size
        total_compressed += max(info.compress_size, 1)

        if total_uncompressed > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
            raise SecurityViolationError(
                f"Archive exceeds maximum uncompressed size ({MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes)."
            )
        safe_entries.append(normalized)

    ratio = total_uncompressed / max(total_compressed, 1)
    if total_uncompressed > 1024 * 1024 and ratio > MAX_COMPRESSION_RATIO:
        raise SecurityViolationError(
            f"Potential Zip-Bomb detected (compression ratio {ratio:.1f}x > {MAX_COMPRESSION_RATIO}x)."
        )

    return {
        "entry_count": len(infos),
        "total_uncompressed": total_uncompressed,
        "total_compressed": total_compressed,
        "compression_ratio": round(ratio, 2),
        "entries": safe_entries,
    }


def PurePosixParts(path_str: str) -> list[str]:
    return [part for part in path_str.split("/") if part]


class RateLimiter:
    """Thread-safe sliding-window rate limiter per client IP."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, client_ip: str) -> tuple[bool, int]:
        """Return (allowed, remaining_requests) for client_ip."""
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            q = self._hits[client_ip]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False, 0
            q.append(now)
            return True, self.max_requests - len(q)


class AuditLogger:
    """Tamper-evident JSONL security audit logger with SHA-256 hash chaining."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._last_hash = self._load_last_hash()

    def _load_last_hash(self) -> str:
        if not self.log_path.exists():
            return "0" * 64
        try:
            lines = self.log_path.read_text(encoding="utf-8").strip().splitlines()
            if not lines:
                return "0" * 64
            last = json.loads(lines[-1])
            return str(last.get("chain_hash", "0" * 64))
        except Exception:
            return "0" * 64

    def log(self, event: str, client_ip: str, details: dict[str, Any] | None = None) -> str:
        """Append a hash-chained audit record and return its chain hash."""
        with self._lock:
            payload = {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "event": event,
                "client_ip": client_ip,
                "details": details or {},
                "prev_hash": self._last_hash,
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            chain_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            payload["chain_hash"] = chain_hash
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload) + "\n")
            self._last_hash = chain_hash
            return chain_hash

    def verify_chain(self) -> tuple[bool, int]:
        """Verify integrity of the entire audit log hash chain."""
        if not self.log_path.exists():
            return True, 0
        prev = "0" * 64
        count = 0
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                recorded_hash = record.pop("chain_hash", "")
                if record.get("prev_hash") != prev:
                    return False, count
                canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
                expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                if expected != recorded_hash:
                    return False, count
                prev = recorded_hash
                count += 1
        return True, count


SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'; "
        "form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}
