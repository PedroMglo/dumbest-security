# Security policy

This project is in early development and has no supported production release. Do not scan systems or data you do not own or have explicit permission to examine. [Offline-only operation](docs/offline-policy.md) is mandatory for discovery and processing. The separate PostgreSQL worker may use explicitly authorized private connectivity for typed persistence under ADR-007. Telemetry, online verification, hosted scans/tests, automatic uploads and external agents are prohibited. The software must fail closed when local isolation cannot be established.

Report vulnerabilities privately through GitHub private vulnerability reporting if enabled, or contact the maintainer privately to arrange secure disclosure. Do not publish secret values, personal metadata, exploitable reproduction against real systems, real scan reports or vault files in public issues. Use minimal synthetic examples. Never send a master password, private key or live token.

The maintainer must enable and verify the private reporting channel before the first release.
