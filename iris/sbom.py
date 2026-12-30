"""CycloneDX 1.5 SBOM generator for analyzed artifacts and regenerated clean-room projects."""

from __future__ import annotations

import time
import uuid
from typing import Any


def generate_cyclonedx_sbom(
    app_name: str,
    ingestion: dict[str, Any],
    targets: list[str],
) -> dict[str, Any]:
    """Build a valid CycloneDX 1.5 JSON Software Bill of Materials."""
    components: list[dict[str, Any]] = [
        {
            "type": "application",
            "name": app_name,
            "version": "1.0.0-cleanroom",
            "description": f"Clean-room reimplementation derived from {ingestion.get('filename')}",
            "properties": [
                {"name": "iris:source_format", "value": str(ingestion.get("metadata", {}).get("format", "unknown"))},
                {"name": "iris:target_platforms", "value": ",".join(targets)},
            ],
        },
        {
            "type": "file",
            "name": ingestion.get("filename", "source-artifact"),
            "hashes": [
                {"alg": "SHA-256", "content": ingestion.get("sha256", "")},
                {"alg": "SHA-512", "content": ingestion.get("sha512", "")},
            ],
        },
    ]

    # Add standard clean-room target runtime components
    if any(t in targets for t in ("windows", "macos", "linux")):
        components.append(
            {
                "type": "framework",
                "name": "tauri-cleanroom-shell",
                "version": "2.0.0",
                "purl": "pkg:cargo/tauri@2.0.0",
            }
        )
    if "android" in targets:
        components.append(
            {
                "type": "framework",
                "name": "android-adaptive-jetpack-shell",
                "version": "1.0.0",
                "purl": "pkg:maven/androidx.core/core-ktx@1.13.1",
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": [
                {
                    "vendor": "CyberAnonymat Project / Belalingbi Steve",
                    "name": "IRis",
                    "version": "1.0.0",
                }
            ],
        },
        "components": components,
    }
