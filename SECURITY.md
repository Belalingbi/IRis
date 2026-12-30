# Security Policy — IRis

## Supported Versions
| Version | Supported |
|---|---|
| `1.0.x` | Yes |

## Security Architecture & Hardening Controls
IRis is built with defense-in-depth for handling untrusted binaries and archives:

1. **Zero Runtime Dependencies**: Runs exclusively on the Python standard library to eliminate third-party supply-chain vulnerabilities.
2. **Archive Attack Mitigation**:
   - **Zip-Slip**: All archive entry paths are normalized and rejected if absolute or containing `..`.
   - **Zip-Bomb**: Enforces max entry count (`2,000`), max uncompressed size (`100 MiB`), and max compression ratio (`100x`).
3. **Upload & API Bounds**:
   - Enforces `Content-Length` and max artifact size (`50 MiB`).
   - Sliding-window per-IP rate limiting (`120 req/min`).
   - CSRF protection via `X-IRis-Request: 1` and strict `Origin`/`Host` validation.
4. **Browser & XSS Hardening**:
   - Strict `Content-Security-Policy` (`script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).
   - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
   - Zero `innerHTML` usage on untrusted strings; HTML escaping on all generated outputs.
5. **Tamper-Evident Audit Trail**:
   - All analyses, exports, and blocked requests are recorded in `logs/security_audit.jsonl` with SHA-256 hash chaining.
6. **Clean-Room Policy Enforcement**:
   - Explicitly rejects directives involving DRM bypass, keygens, or malware generation.

## Reporting a Vulnerability
Please report security vulnerabilities responsibly to:
- `belalingbi@gmail.com`
- `cyberanonymat@gmail.com`

Include steps to reproduce, impact assessment, and any proof-of-concept. We will acknowledge receipt within 48 hours.
