# Synthetic validation and release gates

## Evidence from 2026-12-13

The owner authorized temporary Codex Cloud development and provisioning for PR #33. The exception covers development only. No hosted workflow was added. The workspace began at 6300bc2. Tests used generated synthetic inputs and the checked-in graph. No external endpoint was used by a test.

| Check | Result and boundary |
| --- | --- |
| Rust stable 1.100.1, Cargo 1.100.1, GCC 14.2, SQLite 3.46.1, libseccomp 2.6.0 | Offline locked debug and optimized builds passed on Debian Linux x86_64. The minimum declared Rust version was not tested. |
| Formatting, all-target check, strict Clippy | Passed the [documented commands](rust-migration.md) and Clippy with all features. |
| Default workspace tests | 54 harness tests passed, plus three standalone processes for the kernel guard, pinned scopes and format hints. The suite also passed with a separate build directory against local vendored sources. |
| Linux guard | Seccomp filter count increased. IPv4, IPv6, Unix sockets, socketpair, io_uring and pidfd_getfd probes returned EPERM, including after fork and exec. Probes never connected. An additional filter denied opening files and writing to stdout. The host already has its own restrictions. |
| Coverage and projection | Tests cover symlinks, renamed directories, hardlinks, FIFO, insufficient permissions, cancellation, duplicates, unknown files, malformed claims, evidence and domain separation. All 18 in-memory format cases passed. The CLI only scans metadata. |
| Local SQLite | Synthetic scan, reopen in a separate process, catalog, lineage, impact and review passed. Tests reject insecure permissions, aliases, alternate domains, conflicting retries, unexpected sidecars and corrupt storage. The test checked for synthetic filename, path and content canaries in the database. |
| PostgreSQL 17.12 | One opt-in test passed separately with a temporary local Unix socket. It checked the absence of TCP listening, both schema drafts, foreign keys, duplicate rejection, coverage and blob constraints, cascade and rollback. No application client or broker is enabled. |

The optimized inventory benchmark makes 2,000 empty synthetic files, including 500 profile matches, then times 11 metadata scans excluding creation and cleanup. Two runs had medians of 21.12 ms and 12.93 ms. This measures a warm, small directory in a shared environment. It gives no estimate of real disk throughput, parser accuracy, CPU or memory under production load.

## Dependency review

The official rustup installer checksum and signed Debian repository indexes were checked at provisioning. Cargo.lock pins 112 registry packages including test and non-host dependencies. All 112 cached archives matched the SHA-256 values in the lock. Regeneration offline from the versioned vendor directory produced an identical lockfile. Local vendor sources and native tools remain outside the repository. No third-party binaries are redistributed.

| Direct dependency | Review |
| --- | --- |
| serde 1.0.230, serde_json 1.0.157 | MIT or Apache-2.0. Typed, closed-field decoding and bounded graph input. Serde derives run during the build. |
| chrono 0.4.46 | MIT or Apache-2.0. Standard library only, no clock or OS timezone feature. CLI run timestamps come from SystemTime. |
| libc 0.2.191 | MIT or Apache-2.0. Review unsafe Linux ABI calls with each kernel or crate upgrade. |
| rusqlite 0.32.1 | MIT. Uses system SQLite. This is an older crate line. Review updates and distribution security patches before release. |
| jsonschema 0.46.10 | MIT. Development only, default features disabled to omit file and HTTP retrieval. Reassess newer compatible versions and transitive regex and Unicode dependencies before release. |

The Cargo metadata review found permissive options including MIT, Apache-2.0, Unicode-3.0, MIT-0 and Zlib. Preserve required notices. Check native SQLite, PostgreSQL and dynamically linked libseccomp licensing independently before packaging. Registry hashes establish consistency with the lock, not author trust. No current offline RustSec advisory database or independent maintainer audit was available. Advisory review, SBOM, signed artifacts, reproducibility across machines and a distribution license remain open.

## Storage semantics

- The CLI projects recognized profiles through ds-discovery into a validated graph. The source represents the selected scope as a whole. A locator is the zero-based index of a candidate in that snapshot's sorted inventory. A new snapshot starts a new namespace. Never join these ordinals across runs or infer copying, identity, ownership, authentication or rotation from them.
- Use only opaque, nonsensitive domain and run identifiers. Timestamps reflect scan start and final observation projection. Coverage refers to metadata traversal. Only complete or partial coverage and profile evidence persist. Version 2 also preserves skip counts and protected location comparisons. The default CLI snapshot excludes paths. The original, path-bearing inventory port remains in memory.
- Use a separate absolute local directory per domain with mode 0700 owned by the invoking unprivileged user. The directory must initially be empty. Ancestors must be trusted, without symlink components. SQLite uses a single 0600 file, NOFOLLOW, private cache, trusted schema disabled, in-memory temp storage and full synchronous writes. Local snapshots use migrations 0002 through 0004. Reads check application ID, format version, domain, mode and graph integrity.
- The initial 80f1bcf database was plaintext. Current snapshots use SQLCipher as described in [catalog storage](catalog.md). Require encrypted local storage with trusted processes and backups. Rollback resistance, automatic retention and automatic repair remain open. Do not copy a live database or delete an unexpected journal. Close writers and preserve the directory for offline recovery review. Sidecars cause refusal. Recovery and migration from earlier formats have not been qualified.
- The PostgreSQL test feature accepts only the trusted binary directory. It creates a private cluster with peer authentication, disables TCP, clears inherited client configuration and stops the server. It exercises SQL with the installed PostgreSQL tools. The unreleased PostgreSQL schema uses occurrence ordinals instead of reversible paths.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-storage --features postgres-synthetic --test postgres_synthetic
```

## Mandatory local work before expanding access

1. Reproduce the Linux guard tests outside the cloud sandbox. Validate Landlock availability, bind and automount changes, mount races, inherited pipes and terminals, descriptor isolation, hard timeouts and memory pressure. Reject privileged execution. Review the worker input and output boundaries independently.
2. Keep content reads, unlock and correlation disabled until the security gates pass. Exercise adversarial parser corpora and canary checks before trusting any detector. No LAN, overlay or production database is needed for current checks.
3. Review encrypted storage, tamper detection, crash recovery, backup and restore, domain authorization, retention and deletion. Validate the future PostgreSQL broker with least privilege, typed projections, peer identity, rejected destinations and no fallback. Private TCP also needs route and destination confinement, verified TLS and authorization. Keep public endpoints unsupported.
4. Repeat [offline checks](rust-migration.md), dependency review and performance tests on target hardware. Verify the private disclosure channel before a release. No claim of production readiness.
