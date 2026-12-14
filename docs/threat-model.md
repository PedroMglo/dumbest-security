# Threat model and security baseline

Status: initial design, not an audited implementation. [Mandatory offline policy](offline-policy.md) supersedes network-capable designs. Applies to a public repository and locally executed software.

ADR-007 adds a separate, optional PostgreSQL persistence trust boundary. Discovery workers retain zero network capability. Only sanitized typed metadata crosses the persistence port; same-host Unix socket or explicitly authorized private LAN/VPN/overlay endpoint (including Tailscale). Private TCP remains disabled until destination and route confinement are tested. Private address ranges alone do not prove trust; external database connectivity is unsupported. VPN/firewall/relay administration belongs to the operator. Database role, TLS, backups, rejected destinations and no raw secrets are release gates.

## Trust boundaries and data flow

User selects authorized local paths or offline provider snapshots -> read-only collector -> local metadata observation -> validation/redaction -> local catalog -> local queries; no automatic exports. File contents, unlocked vault entries and provider credentials (when supported) stay inside an isolated source adapter. Future collectors must never forward raw secret values, private keys or source excerpts. All processing remains local; no network calls, telemetry or remote providers. A separate correlation key, if introduced, must be scoped and protected independently. Equality fingerprints and catalog metadata are also sensitive.

Personal and work domains require separately configured authorization, storage and correlation keys; no cross-domain queries by default. No root scan or vault unlock as an implicit action. The only connection in this draft is a [separate persistence worker](postgres.md) opening one pinned, same-UID PostgreSQL Unix socket. It accepts coverage summaries or bounded synthetic scan projections with allowlisted profile labels and numeric timestamps. Times, ordering and counts are sensitive. Reject untrusted producers and output destinations. No arbitrary graph, path, protected location tag or review annotation belongs in this channel. Clipboard and process-memory capture, automatic rotations and deletion remain outside scope.

| Threat | Control / gate | Residual risk |
| --- | --- | --- |
| Path traversal, symlinks, mount escapes, file races | Explicit scopes, O_PATH handles, openat2 with no descendant mount crossings, statx mount IDs, bounded traversal | Live mount changes, moved directories and hostile trees require stronger confinement and local review |
| Malformed input, archives, malicious plugins | Metadata-only today; later bounded parsers, sandbox, no execution, fuzzing, archive limits | Unimplemented adapters cannot be considered safe |
| Accidental disclosure | Typed allowlisted output; no values, excerpts, raw scanner logs or provider errors; synthetic tests only | Paths and titles can contain sensitive data; local report is not safe to publish |
| Catalog theft | Opt-in SQLite snapshots, dedicated private directory, owner and mode checks, single domain, no raw paths in snapshots | SQLCipher authenticates encrypted pages. Key theft and replay of older valid copies remain risks. Use an encrypted volume. An interrupted writer requires operator review. Only synthetic backup and restore have been exercised |
| Cross-domain correlation | Separate keys and domains; no exposed equality oracle | Correlation engine not implemented |
| Compromised collectors/dependencies | Capability isolation, pinned dependencies, minimal permissions, signed releases | Supply chain controls require verification |
| False lineage / stale inventory | Evidence and confidence, separate observation time, incomplete coverage, no automatic destructive actions | Unknown usage cannot be ruled out |
| Denial of service | Scanner budgets, cancellation, bounded reports. Sealed format, projection query and PostgreSQL workers have hard CPU, address space and alarm limits | Blocking filesystem calls may exceed cooperative deadline |

The scanner performs no content access. A mandatory Linux seccomp guard blocks socket calls and selected alternate paths before scan or plan. It rejects inherited sockets, unsupported hosts and unavailable enforcement; mount-type checks reject known remote/unknown paths. This is defense in depth, not a complete OS sandbox or a proof that a local filesystem has no remote backing. A process compromised under the same OS identity is outside its guarantees. The current CLI outputs metadata to local stdout; do not redirect into a public report or CI artifact.

At startup, regular standard streams must refer to an allowed mount and match a fresh O_PATH lookup of the procfs name by mount, device and inode. Anonymous pipes and terminals still require trusted launchers. A launcher could forward output or redirect it after the check. The checks cannot establish authorization to disclose metadata. The computation-only filter blocks file and stream I/O. The projection query filter accepts stdin from an anonymous pipe and allows only standard output and error for writes. A producer can still starve the consumer until the watchdog expires. The snapshot decoder and graph validator must reject unexpected fields and counts before any results are displayed. The PostgreSQL worker requires its own tightly scoped I/O.

## Release/security gates

- Synthetic-only fixtures, unit and adversarial regression tests; check no canary secret escapes output or exception diagnostics.
- Local tests only; hosted GitHub Actions workflow removed. Pre-provision verified dependencies offline; no download or automatic update in tests.
- Add offline secret scanning and dependency/SBOM review, with pinned versions, once engines are selected. No credential validation calls.
- Sign release artifacts and provenance, verify reproducible builds and maintain a revocation/rollback procedure before distribution.
- Security review for every connector, runtime observer, correlation primitive and export path.
- Follow [OWASP Secrets Management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html) and [OpenSSF Scorecard](https://github.com/ossf/scorecard).

Full local dependency/secret scanning, signed offline release pipeline, storage confinement, adversarial egress tests and stronger sandbox are pending. Do not claim production readiness until independently tested.
