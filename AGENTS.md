# Mandatory security policy for contributors and coding agents

The owner requires **offline-only, local-only operation**. This overrides earlier roadmap language, ADRs and issue text. Read docs/offline-policy.md before changing code.

- No network-capable runtime path, online mode, cloud services, DNS, HTTP(S), telemetry, analytics, crash upload, update checks, license checks, remote validation, remote secret providers or hosted LLMs. No external API or MCP integration. No LAN or loopback listeners in the scanner.
- Enforce isolation before accessing any target. Fail closed if enforcement is absent. Never weaken or bypass it to make a test pass. No user-controlled network opt-out. Linux first; other platforms remain unavailable until equivalent enforcement is tested.
- All discovery, processing, indexing, cryptography, correlation, reports and tests run on the user's own machine. No CI on hosted runners, remote build/test service, dependency download during tests or execution, or automatic syncing. Pre-provision verified offline dependencies; do not install them at runtime.
- Only inspect explicitly authorized local files, directories and locally mounted storage. Deny network filesystems, untrusted filesystem types, auto-mounts and symlink escapes. No cloud-synced catalog/report folders. External provider integrations are offline imports of deliberately supplied local snapshots only.
- Never send or persist raw passwords, tokens, private keys, excerpts, correlation keys, reports, catalog DBs, paths, or real credential metadata to GitHub or any external service. No real credentials or machine inventories in prompts, logs, commits, issues, or tests. Use synthetic fixtures only.
- GitHub is a source/documentation repository, not a runtime dependency or testing environment. Publish only reviewed source and synthetic artifacts when explicitly authorized by the owner.
- No automatic destructive changes. Local output is sensitive. Future plugins must inherit the same offline boundary and receive separately scoped access; no arbitrary in-process plugins.
- No claim of absolute security. Document threat-model limits, local test evidence and unmet acceptance criteria. Do not close an issue if a security gate is untested or incomplete.
