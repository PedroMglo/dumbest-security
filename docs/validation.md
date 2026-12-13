# Synthetic validation and release gates

## Evidence from 2026-12-13

The owner authorized temporary Codex Cloud development and provisioning for PR #33. The exception covers development only. No hosted workflow was added. The workspace began at 6300bc2. Tests used generated synthetic inputs and the checked-in graph. No external endpoint was used by a test.

| Check | Result and boundary |
| --- | --- |
| Rust stable 1.100.1, Cargo 1.100.1, GCC 14.2, SQLCipher 4.14.0 Community (SQLite 3.51.3), OpenSSL, libseccomp 2.6.0 | Offline locked debug and optimized builds passed on Debian Linux x86_64. The minimum declared Rust version was not tested. |
| Formatting, all-target check, strict Clippy | Passed the [documented commands](rust-migration.md) and Clippy with all features. |
| Default workspace tests | 68 harness tests passed, plus six standalone processes for kernel isolation, pinned scopes, sealed format hints, SQLCipher interruption, SDK binding and the offscreen desktop view. The suite also passed with a separate build directory against local vendored sources. |
| Linux guard | Seccomp filter count increased. IPv4, IPv6, Unix sockets, socketpair, io_uring and pidfd_getfd probes returned EPERM, including after fork and exec. Probes never connected. An additional filter denied opening files and writing to stdout. A separate watchdog test inherited an ignored, blocked alarm and a short deadline. The sealed child was terminated by SIGALRM. Both the sandbox and a separate Cloud kernel probe returned ENOSYS for the Landlock ABI. The doctor command refused readiness. |
| Coverage and projection | Tests cover symlinks, renamed directories, hardlinks, FIFO, insufficient permissions, cancellation, duplicates, unknown files, malformed claims, evidence and domain separation. Bounded nested JSON and malformed in-memory cases passed. The registry also handles names with invalid UTF-8. Progress and logical-byte budgets cover unknown names and repeated hard links. The CLI only scans metadata. |
| Local SQLite | Synthetic scan, reopen in a separate process, catalog, lineage, impact and review passed. Tests reject insecure permissions, aliases, alternate domains, conflicting retries, unexpected sidecars and corrupt storage. Wrong-key and page-tamper tests passed. The history test follows exact locations across changing ordinals. Abrupt process exit with an open transaction left a journal. The application refused both access modes and preserved it. A verified backup restored the pre-interruption run. |
| PostgreSQL 17.12 | Two opt-in tests passed in separate temporary clusters. Schema constraints, cascade, rollback and a native coverage round trip passed. The broker refused invalid projections, an invalid server response, excess permissions, privilege elevation and conflicting retries. TCP was disabled. The Cloud sandbox denied socket binding, so the owner-authorized cluster tests ran outside that sandbox. The worker installed its own Seccomp restrictions. |

The optimized inventory benchmark makes 2,000 empty synthetic files, including 500 profile matches, then times 11 metadata scans excluding creation and cleanup. The latest median was 12.158 ms. This measures a warm, small directory in a shared environment. It gives no estimate of real disk throughput, parser accuracy, CPU or memory under production load.

The [sealed label benchmark](file-profiles.md) checked 14 synthetic examples per batch. There were 5 true positives, 1 false positive, 6 true negatives and 2 false negatives. Precision was 83.3% and recall 71.4% on these examples only. The median for 140,000 classifications including process startup was 17.073 ms over seven samples.

## Dependency review

The official rustup installer checksum and signed Debian repository indexes were checked at provisioning. Cargo.lock pins 185 registry packages including test and non-host dependencies. All 185 cached archives matched the SHA-256 values in the lock. Regeneration offline from the versioned vendor directory produced an identical lockfile. Local vendor sources and native tools remain outside the repository. No third-party binaries are redistributed.

| Direct dependency | Review |
| --- | --- |
| serde 1.0.230, serde_json 1.0.157 | MIT or Apache-2.0. Typed, closed-field decoding and bounded graph input. Serde derives run during the build. |
| chrono 0.4.46 | MIT or Apache-2.0. Standard library only, no clock or OS timezone feature. CLI run timestamps come from SystemTime. |
| libc 0.2.191 | MIT or Apache-2.0. Review unsafe Linux ABI calls with each kernel or crate upgrade. |
| rusqlite 0.40.2 | MIT. Bundled SQLCipher, backup and checked unsigned conversion. Track native SQLCipher, embedded SQLite and OpenSSL patches separately. |
| getrandom 0.4.4, zeroize 1.9.2, hmac 0.12.1, sha2 0.10.9 | MIT or Apache-2.0. OS randomness, best-effort Rust buffer clearing and path comparisons only. The pinned RustCrypto versions have newer major or minor lines. Review coordinated upgrades before distribution. |
| tokio-postgres 0.7.19, tokio 1.54.2 | MIT or Apache-2.0 for the driver, MIT for Tokio. Separate broker only, raw preconnected stream and current-thread reactor. No PostgreSQL driver or Tokio in the discovery CLI dependency tree. Review protocol parsing, authentication and runtime dependencies on upgrade. |
| egui 0.31.1 | MIT or Apache-2.0. Earlier compatible line with default features disabled except bundled fonts. Review newer releases and font parsing. Font redistribution adds OFL-1.1 and Ubuntu-font-1.0 obligations. |
| jsonschema 0.46.10 | MIT. Development only, default features disabled to omit file and HTTP retrieval. Reassess newer compatible versions and transitive regex and Unicode dependencies before release. |

The Cargo metadata review found permissive options including MIT, Apache-2.0, Unicode-3.0, MIT-0 and Zlib. Preserve required notices. Check SQLCipher Community, OpenSSL, native SQLite, PostgreSQL and dynamically linked libseccomp licensing independently before packaging. Registry hashes establish consistency with the lock, not author trust. No current offline RustSec advisory database or independent maintainer audit was available. Advisory review, SBOM, signed artifacts, reproducibility across machines and a distribution license remain open.

## Storage semantics

- The CLI projects recognized profiles through ds-discovery into a validated graph. The source represents the selected scope as a whole. A locator is the zero-based index of a candidate in that snapshot's sorted inventory. A new snapshot starts a new namespace. Never join these ordinals across runs or infer copying, identity, ownership, authentication or rotation from them.
- Use only opaque, nonsensitive domain and run identifiers. Timestamps reflect scan start and final observation projection. Coverage refers to metadata traversal. Only complete or partial coverage and profile evidence persist. Version 2 also preserves skip counts and protected location comparisons. The default CLI snapshot excludes paths. The original, path-bearing inventory port remains in memory.
- Use a separate absolute local directory per domain with mode 0700 owned by the invoking unprivileged user. The directory must initially be empty. Ancestors must be trusted, without symlink components. SQLite uses a single 0600 file, NOFOLLOW, private cache, trusted schema disabled, in-memory temp storage and full synchronous writes. Local snapshots use migrations 0002 through 0004. Reads check application ID, format version, domain, mode and graph integrity.
- The initial 80f1bcf database was plaintext. Current snapshots use SQLCipher as described in [catalog storage](catalog.md). Require encrypted local storage with trusted processes and backups. Rollback resistance, automatic retention and automatic repair remain open. Do not copy a live database or delete an unexpected journal. Close writers and preserve the directory for offline recovery review. Sidecars cause refusal. Recovery and migration from earlier formats have not been qualified.
- The PostgreSQL test feature accepts only the trusted binary directory. It creates a private cluster with peer authentication, disables TCP, clears inherited client configuration and stops the server. It exercises SQL with the installed PostgreSQL tools and the [isolated coverage worker](postgres.md). The unreleased PostgreSQL schema uses occurrence ordinals instead of reversible paths.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-storage -p ds-pg-store --features postgres-synthetic --test postgres_synthetic --test broker
```

## Mandatory local work before expanding access

1. Reproduce the Linux guard tests outside the cloud sandbox. Validate Landlock availability, bind and automount changes, mount races, inherited pipes and terminals, descriptor isolation, hard timeouts and memory pressure. Reject privileged execution. Review the worker input and output boundaries independently.
2. Keep content reads, unlock and correlation disabled until the security gates pass. Exercise adversarial parser corpora and canary checks before trusting any detector. No LAN, overlay or production database is needed for current checks.
3. Review encrypted storage, tamper detection, crash recovery, backup and restore, domain authorization, retention and deletion. Independently review the experimental PostgreSQL broker with least privilege, typed projections, peer identity, rejected destinations and no fallback. Private TCP also needs route and destination confinement, verified TLS and authorization. Keep public endpoints unsupported.
4. Repeat [offline checks](rust-migration.md), dependency review and performance tests on target hardware. Verify the private disclosure channel before a release. No claim of production readiness.

## Development still open

These are engineering tasks in addition to the machine-specific checks. Full graph parity and migrations for PostgreSQL, event replay, identity reconciliation across renames, manual annotations, broader synthetic format corpora, vault and certificate connectors, reviewed correlation, desktop integration and signed packaging remain incomplete. Keep them separate from local test sign-off. No production source, vault or real network is required for the tests above.
