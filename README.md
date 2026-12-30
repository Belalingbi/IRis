<p align="center">
  <img src="web/assets/iris-logo.jpeg" alt="IRis Logo" width="220" />
</p>

# IRis — Reverse Engineering & Clean-Room Recompilation AI

**IRis** is a universal, security-hardened platform for **defensive reverse engineering, interoperability analysis, and clean-room multi-platform reimplementation** (**Windows, macOS, Linux, and Android**).

> **Clean-Room & Legal Compliance:** IRis is strictly designed for defensive security auditing, legacy modernization, and clean-room reimplementation. Bypassing DRM, generating serial keys/keygens, or extracting proprietary secrets is explicitly blocked by policy and technical guardrails.

---

## Key Features

- **Universal Binary & Archive Ingestion (`iris/ingestor.py`)**
  - Parses **PE/EXE/DLL** (x86, x64, ARM64), **ELF** (32/64-bit, x86_64, AArch64, RISC-V), **Mach-O** (Universal/Fat, x86_64, ARM64), **ZIP / APK / AAB / JAR**, and **ISO-9660** disk images.
  - Calculates **Shannon entropy** per section to detect packed or encrypted payloads and halt cleanly with a partial report.
  - Extracts bounded ASCII/UTF-16LE strings, network observables, capability hints, and licensing indicators.
- **Cybersecurity & Hardening by Design (`iris/hardening.py`, `iris/security.py`)**
  - **Zero-Dependency Core**: Pure Python 3.10+ standard library runtime — eliminates third-party supply-chain attack surface.
  - **Zip-Slip & Zip-Bomb Protection**: Rejects path traversal (`..`, absolute paths), excessive entry counts, and decompression ratios `> 100x`.
  - **Secret Redaction**: Detects and redacts leaked tokens/keys (AWS, GitHub, JWT, private keys) so regenerated repos contain **0 embedded secrets**.
  - **HTTP Hardening**: Enforces strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, CSRF header & Origin/Host validation, and sliding-window IP rate limiting.
  - **Tamper-Evident Audit Log**: SHA-256 hash-chained `logs/security_audit.jsonl` verifying every analysis, export, and security violation.
- **Intermediate Representation (IR) & Clean-Room Generator (`iris/ir_engine.py`, `iris/generator.py`)**
  - Synthesizes a structured IR with bounded **Auto-Decision** recommendations and confidence scores.
  - Exports a ready-to-build **Clean-Room Multi-OS `.zip` Bundle** containing a portable Rust core (`core-rust/`), hardened Desktop/Web UI (`ui-desktop/`), adaptive least-privilege Android manifest (`android/`), **CycloneDX 1.5 SBOM** (`sbom.cdx.json`), Security Audit Report, and GitHub Actions CI/CD workflow.

---

## Quick Start (Zero Dependencies)

Requires **Python 3.10+** (tested on Python 3.14).

### 1. Start the Hardened Web Dashboard & API
```bash
python -m iris serve --host 127.0.0.1 --port 8420
```
Then open `http://127.0.0.1:8420` in your browser.

### 2. Use the CLI
Analyze a built-in synthetic sample (`pe`, `elf`, or `apk`) or any local binary/archive:
```bash
python -m iris analyze sample:pe --app-name MyCleanApp --export-zip MyCleanApp.zip
python -m iris analyze path/to/binary.exe --app-name ModernTool
```

### 3. Run with Docker (Hardened Non-Root Container)
```bash
docker build -t iris-platform .
docker run --rm -p 8420:8420 --read-only --tmpfs /app/logs iris-platform
```

### 4. Run Automated Security & Unit Tests
```bash
python -m unittest discover -s tests -v
```

---

## Author & Contact

**Powered by Belalingbi Steve — CyberAnonymat Project**
- GitHub: [https://github.com/Belalingbi/](https://github.com/Belalingbi/)
- Email: `belalingbi@gmail.com` | `belalingbi@europe.com` | `cyberanonymat@gmail.com`

## License
Released under the [MIT License](LICENSE).
