"""Binary and archive ingestion engine for PE, ELF, Mach-O, ZIP/APK/AAB, and ISO."""

from __future__ import annotations

import hashlib
import io
import math
import re
import struct
import zipfile
from typing import Any

from .hardening import MAX_UPLOAD_BYTES, SecurityViolationError, inspect_zip_safety, sanitize_filename

ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{5,120}")
UTF16_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,80}")
URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,120}")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")

PE_MACHINES = {
    0x014C: "x86 (32-bit)",
    0x8664: "x86_64 (64-bit)",
    0xAA64: "ARM64",
    0x01C4: "ARMv7",
}

ELF_MACHINES = {
    0x03: "x86",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}

MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
}

CAPABILITY_KEYWORDS = {
    "network": ("http://", "https://", "socket", "WSAStartup", "connect", "curl", "URLSession", "OkHttp"),
    "filesystem": ("CreateFile", "fopen", "open(", "WriteFile", "ReadFile", "AppData", "ScopedStorage"),
    "crypto": ("AES", "SHA256", "EVP_", "BCrypt", "CryptAcquire", "Cipher", "RSA"),
    "ui": ("CreateWindow", "gtk_", "QApplication", "Cocoa", "NSWindow", "Activity", "WebView", "Tauri"),
    "ipc_process": ("CreateProcess", "fork", "execve", "ShellExecute", "popen", "Pipe"),
}

LICENSE_KEYWORDS = (
    "license",
    "serial",
    "activation",
    "product key",
    "trial expired",
    "drm",
    "flexlm",
    "hasp",
    "hardware id",
    "hwid",
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0.0 to 8.0 bits/byte) of a byte buffer."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return round(entropy, 3)


def extract_strings(data: bytes, max_strings: int = 300) -> list[str]:
    """Extract bounded printable ASCII and UTF-16LE strings."""
    results: list[str] = []
    seen: set[str] = set()

    for match in ASCII_STR_RE.finditer(data[:4_000_000]):
        s = match.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            results.append(s)
            if len(results) >= max_strings:
                return results

    for match in UTF16_STR_RE.finditer(data[:2_000_000]):
        s = match.group(0).decode("utf-16-le", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            results.append(s)
            if len(results) >= max_strings:
                return results

    return results


def _parse_pe(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "PE", "os_family": "Windows", "sections": []}
    if len(data) < 0x40:
        return info
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        info["note"] = "DOS stub without valid PE signature"
        return info

    machine, num_sections, _, _, _, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, pe_offset + 4
    )
    info["arch"] = PE_MACHINES.get(machine, f"0x{machine:04x}")
    info["is_dll"] = bool(characteristics & 0x2000)
    info["section_count"] = num_sections

    sec_offset = pe_offset + 24 + opt_size
    sections: list[dict[str, Any]] = []
    for i in range(min(num_sections, 32)):
        off = sec_offset + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("ascii", errors="replace") or f"sec_{i}"
        vsize, _, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
        sec_bytes = data[raw_ptr : raw_ptr + min(raw_size, 2_000_000)] if raw_ptr < len(data) else b""
        sections.append(
            {
                "name": name,
                "virtual_size": vsize,
                "raw_size": raw_size,
                "entropy": shannon_entropy(sec_bytes),
            }
        )
    info["sections"] = sections
    return info


def _parse_elf(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "ELF", "os_family": "Linux/Unix"}
    if len(data) < 20:
        return info
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    info["bits"] = 64 if ei_class == 2 else 32
    info["endian"] = "little" if ei_data == 1 else "big"
    e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
    type_map = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}
    info["elf_type"] = type_map.get(e_type, f"0x{e_type:x}")
    info["arch"] = ELF_MACHINES.get(e_machine, f"0x{e_machine:04x}")
    return info


def _parse_macho(data: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {"format": "Mach-O", "os_family": "macOS/iOS"}
    if len(data) < 8:
        return info
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", data, 4)[0]
        info["universal_binary"] = True
        info["arch_count"] = min(nfat, 16)
        info["arch"] = "Universal (Fat)"
        return info
    endian = "<" if magic in (0xCEFAEDFE, 0xCFFAEDFE) else ">"
    cpu_type = struct.unpack_from(f"{endian}I", data, 4)[0]
    info["bits"] = 64 if magic in (0xFEEDFACF, 0xCFFAEDFE) else 32
    info["arch"] = MACHO_CPUS.get(cpu_type, f"0x{cpu_type:08x}")
    return info


def _parse_zip_or_android(data: bytes, filename: str) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        safety = inspect_zip_safety(zf)
        entries = safety["entries"]
        fmt = "ZIP"
        os_family = "Cross-Platform Archive"
        if "AndroidManifest.xml" in entries or any(e.endswith(".dex") for e in entries):
            fmt = "APK"
            os_family = "Android"
        elif any(e.endswith("AndroidManifest.xml") for e in entries):
            fmt = "AAB"
            os_family = "Android"
        elif filename.lower().endswith(".jar"):
            fmt = "JAR"
            os_family = "JVM"
        return {
            "format": fmt,
            "os_family": os_family,
            "arch": "dalvik/arm64-v8a" if fmt in {"APK", "AAB"} else "archive",
            "archive_safety": {
                "entry_count": safety["entry_count"],
                "total_uncompressed": safety["total_uncompressed"],
                "compression_ratio": safety["compression_ratio"],
            },
            "sample_entries": entries[:40],
        }


def ingest_artifact(data: bytes, filename: str) -> dict[str, Any]:
    """Ingest and statically inspect a binary, installer, or disk image."""
    if not data:
        raise SecurityViolationError("Empty artifact provided.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise SecurityViolationError(
            f"Artifact exceeds maximum allowed size ({MAX_UPLOAD_BYTES} bytes)."
        )

    safe_name = sanitize_filename(filename)
    sha256 = hashlib.sha256(data).hexdigest()
    sha512 = hashlib.sha512(data).hexdigest()
    overall_entropy = shannon_entropy(data[:2_000_000])

    # Format detection via magic bytes
    parsed: dict[str, Any]
    if data[:2] == b"MZ":
        parsed = _parse_pe(data)
    elif data[:4] == b"\x7fELF":
        parsed = _parse_elf(data)
    elif len(data) >= 4 and struct.unpack_from(">I", data, 0)[0] in (
        0xFEEDFACE,
        0xFEEDFACF,
        0xCEFAEDFE,
        0xCFFAEDFE,
        0xCAFEBABE,
    ):
        parsed = _parse_macho(data)
    elif data[:4] == b"PK\x03\x04":
        parsed = _parse_zip_or_android(data, safe_name)
    elif len(data) > 0x8006 and data[0x8001:0x8006] == b"CD001":
        parsed = {"format": "ISO-9660", "os_family": "Disk Image", "arch": "multi"}
    else:
        parsed = {"format": "RAW/Unknown", "os_family": "Unknown", "arch": "unknown"}

    strings = extract_strings(data)
    joined_lower = "\n".join(strings).lower()

    urls = sorted({m.group(0) for s in strings for m in URL_RE.finditer(s)})[:30]
    ips = sorted({m.group(0) for s in strings for m in IPV4_RE.finditer(s)})[:30]

    capabilities: list[str] = []
    for cap, kws in CAPABILITY_KEYWORDS.items():
        if any(kw.lower() in joined_lower for kw in kws):
            capabilities.append(cap)

    license_indicators = [kw for kw in LICENSE_KEYWORDS if kw in joined_lower]

    packed_suspected = overall_entropy > 7.2 or any(
        sec.get("entropy", 0) > 7.2 for sec in parsed.get("sections", [])
    )

    return {
        "filename": safe_name,
        "size_bytes": len(data),
        "sha256": sha256,
        "sha512": sha512,
        "entropy": overall_entropy,
        "packed_or_encrypted_suspected": packed_suspected,
        "metadata": parsed,
        "capabilities": capabilities,
        "license_indicators": license_indicators,
        "network_observables": {"urls": urls, "ipv4": ips},
        "strings_sample": strings[:60],
        "strings_total_sampled": len(strings),
    }
