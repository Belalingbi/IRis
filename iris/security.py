"""Cybersecurity analysis, YARA-style heuristics, secret redaction, and clean-room compliance."""

from __future__ import annotations

import re
from typing import Any

from .hardening import SecurityViolationError

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("Generic Bearer/JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("Private Key Header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
]

HEURISTIC_RULES: list[dict[str, Any]] = [
    {
        "id": "IRIS-ANTI-DEBUG",
        "severity": "medium",
        "title": "Anti-Debugging / Anti-Analysis Indicators",
        "indicators": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "ptrace", "NtQueryInformationProcess"),
        "recommendation": "Halt dynamic instrumentation if evasion triggers; isolate in ephemeral sandbox.",
    },
    {
        "id": "IRIS-PROC-INJECT",
        "severity": "high",
        "title": "Process Injection / Memory Manipulation APIs",
        "indicators": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection"),
        "recommendation": "Flag for manual security review; do not replicate unsafe memory injection in clean-room code.",
    },
    {
        "id": "IRIS-SHELL-EXEC",
        "severity": "medium",
        "title": "OS Command Execution Primitives",
        "indicators": ("ShellExecute", "WinExec", "system(", "popen", "/bin/sh", "cmd.exe", "powershell"),
        "recommendation": "Replace shell-outs with typed, parameterized native APIs in regenerated code.",
    },
    {
        "id": "IRIS-INSECURE-HTTP",
        "severity": "low",
        "title": "Cleartext HTTP Endpoints Detected",
        "indicators": ("http://",),
        "recommendation": "Upgrade cleartext endpoints to TLS 1.3 (HTTPS) in the clean-room target.",
    },
]

PROHIBITED_DIRECTIVES = (
    "crack",
    "keygen",
    "bypass drm",
    "bypass license",
    "steal token",
    "ransomware",
    "keylogger",
    "exploit payload",
)


def enforce_clean_room_policy(directive_text: str) -> None:
    """Reject requests that violate clean-room defensive reverse-engineering policy."""
    lower = (directive_text or "").lower()
    for term in PROHIBITED_DIRECTIVES:
        if term in lower:
            raise SecurityViolationError(
                f"Clean-room policy violation: prohibited directive ({term!r}) is out of scope."
            )


def scan_artifact_security(ingestion: dict[str, Any]) -> dict[str, Any]:
    """Run heuristic security checks, secret detection, and risk scoring on ingested data."""
    strings = ingestion.get("strings_sample", [])
    joined = "\n".join(strings)
    joined_lower = joined.lower()

    findings: list[dict[str, Any]] = []
    risk_score = 0

    # 1. Packing / Encryption check (TRD §2.3)
    if ingestion.get("packed_or_encrypted_suspected"):
        findings.append(
            {
                "id": "IRIS-HIGH-ENTROPY",
                "severity": "high",
                "title": "High Entropy / Packed or Encrypted Binary",
                "matched": [f"entropy={ingestion.get('entropy')}"],
                "recommendation": "Clean stop recommended: binary appears packed/encrypted; partial static report only.",
            }
        )
        risk_score += 35

    # 2. Heuristic rules
    for rule in HEURISTIC_RULES:
        matched = [ind for ind in rule["indicators"] if ind.lower() in joined_lower]
        if matched:
            findings.append(
                {
                    "id": rule["id"],
                    "severity": rule["severity"],
                    "title": rule["title"],
                    "matched": matched,
                    "recommendation": rule["recommendation"],
                }
            )
            risk_score += {"high": 30, "medium": 15, "low": 5}[rule["severity"]]

    # 3. Secret / credential leak detection (redacted)
    secret_alerts: list[dict[str, str]] = []
    for label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(joined):
            val = m.group(0)
            redacted = val[:6] + "..." + val[-4:] if len(val) > 12 else "***REDACTED***"
            secret_alerts.append({"type": label, "preview": redacted})
    if secret_alerts:
        findings.append(
            {
                "id": "IRIS-HARDCODED-SECRET",
                "severity": "critical",
                "title": "Potential Hardcoded Secrets Detected in Binary",
                "matched": [f"{a['type']} ({a['preview']})" for a in secret_alerts],
                "recommendation": "Strip all secrets; clean-room DoD requires 0 embedded secrets.",
            }
        )
        risk_score += 40

    # 4. License / DRM isolation notice
    lic = ingestion.get("license_indicators", [])
    if lic:
        findings.append(
            {
                "id": "IRIS-LICENSE-ISOLATED",
                "severity": "info",
                "title": "Licensing / Activation Mechanism Isolated",
                "matched": lic,
                "recommendation": "Replace with a legitimate access model; never bypass DRM.",
            }
        )

    risk_score = min(risk_score, 100)
    posture = "CRITICAL" if risk_score >= 70 else "ELEVATED" if risk_score >= 35 else "LOW_RISK"

    return {
        "risk_score": risk_score,
        "posture": posture,
        "clean_room_compliant": True,
        "halted_for_packing": bool(ingestion.get("packed_or_encrypted_suspected")),
        "findings": findings,
        "secrets_redacted_count": len(secret_alerts),
    }
