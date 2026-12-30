"""Synthetic benign binary sample generators for testing and live demonstration."""

from __future__ import annotations

import io
import struct
import zipfile


def make_sample_pe() -> tuple[str, bytes]:
    """Create a valid minimal PE/x64 executable buffer in memory for safe testing."""
    buf = bytearray(1024)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)  # e_lfanew
    buf[0x80:0x84] = b"PE\x00\x00"
    # COFF header: x64 (0x8664), 1 section
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x8664, 1, 0, 0, 0, 0, 0x0002)
    # Section header '.text'
    sec_off = 0x84 + 20
    buf[sec_off : sec_off + 5] = b".text"
    struct.pack_into("<IIII", buf, sec_off + 8, 256, 0x1000, 256, 0x200)
    # Benign observable strings
    strings = (
        b"CreateWindowExW\x00CreateFileW\x00https://api.example.org/v1/sync\x00"
        b"BCryptHash\x00AppData\\Roaming\\LegacyTool\x00CheckLicenseStatus\x00"
    )
    buf[0x200 : 0x200 + len(strings)] = strings
    return "legacy_tool_x64.exe", bytes(buf)


def make_sample_elf() -> tuple[str, bytes]:
    """Create a valid minimal ELF/AArch64 executable buffer in memory."""
    buf = bytearray(512)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2  # 64-bit
    buf[5] = 1  # little-endian
    buf[6] = 1  # EV_CURRENT
    struct.pack_into("<HH", buf, 16, 2, 0xB7)  # ET_EXEC, AArch64
    strings = b"gtk_init\x00fopen\x00https://updates.example.net/health\x00SHA256_Update\x00"
    buf[128 : 128 + len(strings)] = strings
    return "daemon_arm64.elf", bytes(buf)


def make_sample_apk() -> tuple[str, bytes]:
    """Create a valid minimal Android APK archive buffer in memory."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='com.example.legacy'/>")
        zf.writestr("classes.dex", b"dex\n035\x00OkHttpClient ScopedStorage Activity")
        zf.writestr("res/layout/activity_main.xml", "<LinearLayout/>")
    return "legacy_mobile.apk", bio.getvalue()
