# Threat model and security baseline

Status: initial design, not an audited implementation. [Mandatory offline policy](offline-policy.md) supersedes network-capable designs. Applies to a public repository and locally executed software.

ADR-007 adds a separate, optional PostgreSQL persistence trust boundary. Discovery workers retain zero network capability. Sanitized typed metadata can cross the persistence port through a same-host Unix socket or an explicitly authorized private LAN or overlay endpoint. The [private TCP preview](postgres.md#private-tcp-preview) requires a verified IPv4 destination and interface and a TLS identity anchored to a local CA. Address ranges establish eligibility for route admission. The operator authorizes the selected peer, network and CA and owns VPN, firewall and relay administration. Database role, TLS, backups, rejected destinations and protection of raw secrets are release gates.

## Trust boundaries and data flow

User selects authorized local paths or offline provider snapshots -> read-only collector -> local metadata observation -> validation/redaction -> local catalog -> local queries; no automatic exports. File contents, unlocked vault entries and provider credentials (when supported) stay inside an isolated source adapter. Future collectors must never forward raw secret values, private keys or source excerpts. All processing remains local; no network calls, telemetry or remote providers. A separate correlation key, if introduced, must be scoped and protected independently. Equality fingerprints and catalog metadata are also sensitive.

Personal and work domains require separately configured authorization, storage and correlation keys; no cross-domain queries by default. No root scan or vault unlock as an implicit action. The [separate persistence worker](postgres.md) opens a pinned, same-UID PostgreSQL Unix socket by default. Its TCP preview restricts one prepared socket, accepts authentication material from the trusted launcher on an anonymous pipe and closes its connection capability before authenticating the database. The database receives typed records for coverage, scans, workload references, formats and credential equality. Times, ordering and counts are sensitive. Reject untrusted producers and output destinations. No arbitrary graph, path, protected location tag or review annotation belongs in this channel. Clipboard and process-memory capture, automatic rotations and deletion remain outside scope.

| Threat | Control / gate | Residual risk |
| --- | --- | --- |
| Path traversal, symlinks, mount escapes, file races | Explicit scopes, O_PATH handles, openat2 with no descendant mount crossings, statx mount IDs, bounded traversal | Live mount changes, moved directories and hostile trees require stronger confinement and local review |
| Malformed input, archives, malicious plugins | Bounded parsers in sealed workers for supported synthetic content; metadata traversal for general inventory | Broader parser corpora and independent adapter reviews are required before production use |
| Accidental disclosure | Typed allowlisted output; no values, excerpts, raw scanner logs or provider errors; synthetic tests only | Paths and titles can contain sensitive data; local report is not safe to publish |
| Catalog theft | Opt-in SQLite snapshots, dedicated private directory, owner and mode checks, single domain, no raw paths in snapshots | SQLCipher authenticates encrypted pages. Key theft and replay of older valid copies remain risks. Use an encrypted volume. An interrupted writer requires operator review. Only synthetic backup and restore have been exercised |
| Cross-domain correlation | The synthetic matcher compares supplied specimens within the same declared scope and kind, including comparisons between two explicitly selected captures. It emits report-local relationships and supports only reopening redacted evidence | Scope and capture timestamps rely on the caller. Production correlation and authenticated cross-run identity need independent review |
| False filesystem continuity across scans | The opt-in local query compares protected object metadata within a fixed catalog, scope and boot. Single-link observations, unique mount IDs and birth times limit possible matches. Duplicate tags exclude the pair. The paired review shows intervening captures and their evidence gaps | Kernel object numbers can be reused. Live filesystem races, changes between captures, hard-link sequences and unavailable birth times limit the result. Possible moves require review |
| Compromised collectors/dependencies | Capability isolation, pinned dependencies, minimal permissions, signed releases | Supply chain controls require verification |
| False lineage / stale inventory | Evidence and confidence, separate observation time, incomplete coverage, no automatic destructive actions | Unknown usage cannot be ruled out |
| Denial of service | Scanner budgets, cancellation, bounded reports. Sealed format, projection query and PostgreSQL workers have hard CPU, address space and alarm limits | Blocking filesystem calls may exceed cooperative deadline |

The inventory scanner reads metadata. Content commands use separate sealed workers for bounded synthetic inputs. A mandatory Linux Seccomp guard blocks socket calls and selected alternate paths before scan or plan. It rejects inherited sockets, unsupported hosts and unavailable enforcement. Mount-type checks reject known remote and unknown paths. A local filesystem can still have remote backing, and a process compromised under the same OS identity is outside the guard's guarantees. CLI reports on local stdout may contain sensitive metadata.

At startup, regular standard streams must refer to an allowed mount and match a fresh O_PATH lookup of the procfs name by mount, device and inode. Anonymous pipes and terminals still require trusted launchers. A launcher could forward output or redirect it after the check. The checks cannot establish authorization to disclose metadata. The computation-only filter blocks file and stream I/O. The projection query filter accepts stdin from an anonymous pipe and allows only standard output and error for writes. A producer can still starve the consumer until the watchdog expires. The snapshot decoder and graph validator must reject unexpected fields and counts before any results are displayed. The PostgreSQL worker requires its own tightly scoped I/O.

## Release/security gates

- Synthetic-only fixtures, unit and adversarial regression tests; check no canary secret escapes output or exception diagnostics.
- Local tests only; hosted GitHub Actions workflow removed. Pre-provision verified dependencies offline; no download or automatic update in tests.
- Add offline secret scanning and dependency/SBOM review, with pinned versions, once engines are selected. No credential validation calls.
- Sign release artifacts and provenance, verify reproducible builds and maintain a revocation/rollback procedure before distribution.
- Security review for every connector, runtime observer, correlation primitive and export path.
- Follow [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) and [OpenSSF Scorecard](https://github.com/ossf/scorecard).

Full local dependency/secret scanning, signed offline release pipeline, storage confinement, adversarial egress tests and stronger sandbox are pending. Do not claim production readiness until independently tested.
