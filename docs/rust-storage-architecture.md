# ADR-007 — Rust-native implementation and pluggable persistence

Accepted owner direction, 2026-12-13. Supersedes ADR-001 language choice and ADR-003 storage choice. Narrows ADR-006 only for explicitly configured PostgreSQL persistence; no general online mode.

## Language and workspace

All new first-party executable code, core, CLI, scanners, connectors, storage, policy engine, desktop application, tests and benchmark harnesses are Rust. Cargo workspace, one native toolchain. Existing Python preview is legacy migration evidence only, not a supported product or parallel runtime. Do not remove its safety tests or implementation until Rust parity is demonstrated with synthetic tests. No new Python functionality.

Workspace boundaries: domain (pure types and evidence), application (use cases and ports), isolation (OS controls), discovery (authorized workers), storage (SQLite and PostgreSQL adapters), CLI and later native desktop. Prefer a small workspace initially, split crates only at meaningful trust/dependency boundaries. Keep third-party binaries out of the mandatory runtime; evaluate existing detector rules and algorithms, implement first-party components in Rust. Review licenses before reuse.

Candidate crates: serde, clap, sqlx, tokio (storage broker only if needed), rayon, notify, x509-parser, keepass, hmac, sha2, zeroize, secrecy, rustix, libseccomp bindings, egui, proptest, criterion. No dependency is approved merely by listing it. Pin and audit dependency graphs, minimize features, vendor locally; cargo build/test --offline --locked once lockfile/vendor are provisioned.

## Persistence

SQLite embedded is default and needs no server, socket or network. A native PostgreSQL adapter is the first alternative backend, not an export script or a required server. Backend selection is explicit. Both implement the same typed storage port for sanitized domain records, atomic ingest, queries and migrations. Maintain separate SQL migrations and shared conformance tests for transactions, foreign keys, idempotency, temporal graph queries and error handling. Use parameterized statements and no raw detector payloads. No dual write or automatic fallback by default. A future mirror mode would require separate design and approval.

## Security boundary

Discovery, secret processing, correlation, parsers and plugins remain strictly offline with mandatory kernel-level restrictions; they cannot access PostgreSQL, DNS or other sockets. A separately isolated, minimal persistence process receives only typed, validated, allowlisted metadata through controlled local IPC. It has no access to source files, vault unlock material, raw secrets, fingerprints/correlation keys or arbitrary filesystem paths. SQLite mode needs no network and must retain the offline guard.

PostgreSQL mode is opt-in. Prefer a same-host Unix socket with peer authentication and restricted socket directory. Direct TCP to a user-owned private database is a proposed additional transport, disabled until the owner explicitly approves its scope and a kernel-enforced destination allowlist is validated. No public/cloud destination, DNS, HTTP, telemetry, remote verification, arbitrary socket access, discovery traffic or automatic uploads. If enabled later, require pinned destination IP/port, TLS with certificate/hostname verification using local trust material, dedicated least-privilege database role, protected authentication and no proxy/fallback. Fail closed if policy, transport or isolation fails. The configured database and its backups are part of the trusted data boundary; metadata remains sensitive. Do not scan PostgreSQL for secrets as a consequence of configuring storage.

## Acceptance

Rust migration preserves previous fail-closed behavior; offline synthetic tests validate startup, mount policy, child-process restrictions, coverage and contracts. SQLite and PostgreSQL adapters pass the same contract suite locally, with PostgreSQL test service confined to the same host. Test rejected destination, missing isolation, malformed records, transaction rollback, redacted errors and no unauthorized transmission. No actual user credentials or inventories in tests. No claim that these features exist until implemented and tested.
