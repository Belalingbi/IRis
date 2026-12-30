"""CLI and server entrypoint for IRis (`python -m iris`)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from .generator import build_cleanroom_bundle
from .ingestor import ingest_artifact
from .ir_engine import synthesize_ir
from .samples import make_sample_apk, make_sample_elf, make_sample_pe
from .sbom import generate_cyclonedx_sbom
from .security import scan_artifact_security
from .server import run_server


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="iris",
        description="IRis — Hardened Reverse Engineering & Clean-Room Recompilation AI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start the hardened IRis web dashboard & API")
    serve_p.add_argument("--host", default=os.environ.get("IRIS_HOST", "127.0.0.1"))
    serve_p.add_argument("--port", type=int, default=int(os.environ.get("IRIS_PORT", "8420")))

    analyze_p = sub.add_parser("analyze", help="Analyze a binary/archive or built-in sample")
    analyze_p.add_argument("target", help="File path or sample:pe / sample:elf / sample:apk")
    analyze_p.add_argument("--app-name", default="IRisReborn", help="Rebranded application name")
    analyze_p.add_argument("--export-zip", default="", help="Optional output path for clean-room .zip bundle")

    args = parser.parse_args()

    if args.command == "serve":
        run_server(host=args.host, port=args.port)
        return 0

    if args.command == "analyze":
        if args.target.startswith("sample:"):
            kind = args.target.split(":", 1)[1].lower()
            loaders = {"pe": make_sample_pe, "elf": make_sample_elf, "apk": make_sample_apk}
            if kind not in loaders:
                raise SystemExit(f"Unknown sample {kind!r}. Choose pe, elf, or apk.")
            filename, data = loaders[kind]()
        else:
            p = Path(args.target)
            filename = p.name
            data = p.read_bytes()

        ingestion = ingest_artifact(data, filename)
        sec = scan_artifact_security(ingestion)
        ir = synthesize_ir(ingestion, sec, {"app_name": args.app_name})
        sbom = generate_cyclonedx_sbom(ir["app_name"], ingestion, ir["targets"])

        if args.export_zip:
            bundle = build_cleanroom_bundle(ir, ingestion, sec)
            Path(args.export_zip).write_bytes(bundle)

        print(json.dumps({"ingestion": ingestion, "security": sec, "ir": ir, "sbom": sbom}, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
