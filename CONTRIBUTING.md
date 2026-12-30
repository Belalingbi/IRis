# Contributing to IRis

Thank you for contributing to **IRis**!

## Guidelines
1. **Clean-Room Only**: Contributions must adhere to defensive reverse engineering and clean-room interoperability. PRs enabling DRM bypass, cracking, or malware will be rejected.
2. **Zero Unvetted Dependencies**: Keep the core runtime dependency-free (Python standard library) unless strictly justified.
3. **Security First**: Any new parser or endpoint must include input bounds, path-traversal protection, and unit tests.
4. **Tests**: Ensure `python -m unittest discover -s tests -v` passes before opening a Pull Request.

Contact: `belalingbi@gmail.com` | `cyberanonymat@gmail.com`
