"""Intermediate Representation (IR) synthesizer and bounded Auto-Decision engine."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .hardening import validate_app_name, validate_hex_color
from .security import enforce_clean_room_policy

ALLOWED_TARGETS = ("windows", "macos", "linux", "android")


def synthesize_ir(
    ingestion: dict[str, Any],
    security_report: dict[str, Any],
    brief: dict[str, Any],
) -> dict[str, Any]:
    """Synthesize a clean-room Intermediate Representation (IR) from analysis + user brief."""
    app_name = validate_app_name(brief.get("app_name", "IRisReborn"))
    primary_color = validate_hex_color(brief.get("primary_color", "#00E5FF"))
    accent_color = validate_hex_color(brief.get("accent_color", "#7C3AED"))
    directive = str(brief.get("directive", ""))[:1000]
    enforce_clean_room_policy(directive)

    raw_targets = brief.get("targets") or ["windows", "macos", "linux", "android"]
    targets = [t.lower() for t in raw_targets if isinstance(t, str) and t.lower() in ALLOWED_TARGETS]
    if not targets:
        targets = list(ALLOWED_TARGETS)

    auto_decision_enabled = bool(brief.get("auto_decision", True))
    capabilities = ingestion.get("capabilities", [])

    # Construct screen & workflow graph from detected capabilities
    screens: list[dict[str, Any]] = [
        {"id": "home", "title": f"{app_name} Workspace", "type": "dashboard", "confidence": 0.96}
    ]
    if "filesystem" in capabilities:
        screens.append({"id": "files", "title": "File & Artifact Manager", "type": "io_view", "confidence": 0.89})
    if "network" in capabilities:
        screens.append({"id": "network", "title": "TLS API Connector", "type": "sync_view", "confidence": 0.87})
    if "crypto" in capabilities:
        screens.append({"id": "vault", "title": "Key & Integrity Guard", "type": "security_view", "confidence": 0.84})
    screens.append({"id": "settings", "title": "Preferences & Security", "type": "config", "confidence": 0.95})

    auto_decisions: list[dict[str, Any]] = []
    if auto_decision_enabled:
        auto_decisions = [
            {
                "area": "Architecture",
                "decision": "Decoupled Rust Core + Tauri Desktop Shell + Adaptive Android Layout",
                "confidence": 0.94,
                "rationale": "Separates portable business logic from OS-specific UI constraints.",
            },
            {
                "area": "Transport Security",
                "decision": "Enforce TLS 1.3 & certificate validation on all outbound endpoints",
                "confidence": 0.98,
                "rationale": "Eliminates cleartext HTTP risks detected or latent in legacy binaries.",
            },
            {
                "area": "Android Adaptation",
                "decision": "Bottom navigation + Scoped Storage (no raw filesystem paths)",
                "confidence": 0.91,
                "rationale": "Complies with Android 14+ scoped storage and touch ergonomics.",
            },
        ]

    ir_core = {
        "schema_version": "1.0.0",
        "app_name": app_name,
        "branding": {
            "primary_color": primary_color,
            "accent_color": accent_color,
            "theme": "dark-cyber",
        },
        "source_artifact": {
            "filename": ingestion.get("filename"),
            "sha256": ingestion.get("sha256"),
            "format": ingestion.get("metadata", {}).get("format"),
            "arch": ingestion.get("metadata", {}).get("arch"),
            "os_family": ingestion.get("metadata", {}).get("os_family"),
        },
        "targets": targets,
        "capabilities": capabilities,
        "screens": screens,
        "auto_decisions": auto_decisions,
        "security_constraints": {
            "zero_embedded_secrets": True,
            "tls_only": True,
            "license_module_isolated": bool(ingestion.get("license_indicators")),
            "risk_posture": security_report.get("posture"),
        },
        "repair_loop_policy": {"max_iterations": 5, "escalate_on_block": True},
    }

    ir_hash = hashlib.sha256(json.dumps(ir_core, sort_keys=True).encode("utf-8")).hexdigest()
    ir_core["ir_hash"] = ir_hash
    return ir_core
