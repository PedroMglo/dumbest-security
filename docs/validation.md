# Synthetic validation and release gates

## Evidence from 2026-12-13

The owner authorized temporary Codex Cloud development and provisioning for PR #33. The exception covers development only. No hosted workflow was added. The initial Rust migration began at 6300bc2. The latest increment builds on 21cbc61. Tests used generated synthetic inputs and the checked-in graph. No external endpoint was used by a test.

| Check | Result and boundary |
| --- | --- |
| Rust stable 1.100.1, Cargo 1.100.1, GCC 14.2, SQLCipher 4.14.0 Community (SQLite 3.51.3), OpenSSL, libseccomp 2.6.0 | Offline locked debug and optimized builds passed on Debian Linux x86_64. The minimum declared Rust version was not tested. |
| Formatting, all-target check, strict Clippy | Passed the [documented commands](rust-migration.md) and Clippy with all features. |
| Default workspace tests | 86 harness tests passed with zero failures or ignored tests, plus 11 standalone executables for kernel isolation, snapshot pipe confinement, the SQLCipher projection contract, pinned scopes, sealed format hints, inotify, public certificates, SQLCipher interruption and migration, SDK binding and the offscreen desktop views. The suite also passed with a separate build directory against local vendored sources. |
| Linux guard | Seccomp filter count increased. IPv4, IPv6, Unix sockets, socketpair, io_uring and pidfd_getfd probes returned EPERM, including after fork and exec. Probes never connected. The kernel reported no new privileges and disabled dumpability. A live local output passed. A detached descriptor with a misleading replacement name and an unbound socket as stdout were refused. An additional filter denied opening files, read, write, anonymous mmap and getrandom probes. A separate watchdog test inherited an ignored, blocked alarm and a short deadline. The sealed child was terminated by SIGALRM. Both the sandbox and a separate Cloud kernel probe returned ENOSYS for the Landlock ABI. The doctor command refused readiness. In the separate snapshot reader a blocked stdin timed out. File access, socket creation, descriptor duplication, wrong-direction I/O and executable, shared or file-backed mappings were refused. |
| Coverage and projection | Tests cover symlinks, renamed directories, hardlinks, FIFO, insufficient permissions, cancellation, duplicates, unknown files, malformed claims, evidence and domain separation. The [directory watch](watch.md) matched independent scans after multi-directory updates and a cross-directory rename. A symlink forced full reconciliation with partial coverage and removing it allowed recovery. Root substitution was refused. Sealed [format tests](file-profiles.md) cover nested JSON, YAML and TOML, ambiguous syntax and malformed inputs. The registry also handles names with invalid UTF-8. Progress and logical-byte budgets cover unknown names and repeated hard links. The CLI only scans metadata. Replacing a directory and changing its permissions during traversal each caused a partial result with the unstable subtree discarded. Reaching a candidate budget exactly succeeded. A further match returned a partial scan in SQLCipher and the typed projection. The pipe reader handled a 19,999-profile graph and refused a larger count and an oversized message. |
| Certificate graph | In a sealed process six synthetic certificates yielded six distinct assets. Inferred candidates included both cross-signing paths and excluded an unrelated key with the same CA name. Expiry changed from zero to five findings immediately after the inclusive last second. Two synthetic connector runs added four declared store and workload references. Time filtering excluded later evidence. Identical public keys did not transfer deployments. Unknown fields, every truncated prefix of the example context, duplicate references and out-of-range positions were rejected. No live trust store or revocation lookup. See [PKI limits](pki.md). |
| Temporal, policy and SDK | Backdated evidence, exclusive ends, expired consumption and inferred managers were tested. Fresh and cached traversal results matched across all fixture roots, directions, cutoffs and tested budgets. Overview, lineage, impact, timeline and review were rendered offscreen at two widths. Invalid timestamps and selection changes cleared cached comparisons. A new confirmed shortcut in a cycle changed path support without inventing additional consumers. Truncation on only one side suppressed the delta. The CLI returned identical overview counts from SQLCipher and the isolated reader. See [local queries](local-queries.md). |
| Local SQLite | Synthetic scan, reopen in a separate process, catalog, lineage, impact and review passed. Tests reject insecure permissions, aliases, alternate domains, conflicting retries, unexpected sidecars and corrupt storage. Wrong-key and page-tamper tests passed. Tests cover exact locations across changing ordinals, event replay with a sequence cutoff, conflicting reviews, a rescan requiring review and copy-only migration from encrypted v2 and v3 to v4 with both sources preserved. Tests exercised explicit identity across runs, conflict, withdrawal, backdated correction, immutable events, 101-event pagination and encrypted copy. Abrupt process exit with an open transaction left a journal. The application refused both access modes and preserved it. A verified backup restored the pre-interruption run. Reconciliation distinguished missing coverage from one-sided observations and rejected incompatible scopes. Attention filtering found a reviewed location beyond 100 pending entries. |
| PostgreSQL 17.12 | Two opt-in tests passed in separate temporary clusters. Schema constraints, cascade, rollback and native coverage and bounded synthetic scan round trips passed. The broker refused invalid projections, an invalid server response, excess permissions, privilege elevation and conflicting retries. TCP was disabled. The Cloud sandbox denied socket binding, so the owner-authorized cluster tests ran outside that sandbox. The worker installed its own Seccomp restrictions. Additional checks rejected excessive column grants, delegation, MAINTAIN, database temporary access, added columns and row-level security. Both backends replayed the same empty, partial and multi-page contract cases twice without duplicate runs. |

## Performance on synthetic inputs

Reproduce the four optimized benchmarks with the [offline commands](rust-migration.md). Shared Linux host timings vary. No production disk, real secret, source network or live deployment was measured.

- Inventory used 2,000 empty files with 500 profile matches. Median 20.979 ms across 11 warm scans excluding fixture setup and cleanup. Moving one of the files to a child directory produced a 2,002-entry scope. Seven alternating renames inside the child took a median 100.547 ms from initiating the change to the next watch report. This includes the 100 ms coalescing interval and selective reconciliation of two entries per update. This measures a small active directory with a quiet parent.
- The [sealed label benchmark](file-profiles.md) produced 7 true positives, 1 false positive, 6 true negatives and 0 misses on the original 14 cases. An additional 16 cases yielded 6 true positives, 1 false positive, 7 true negatives and 2 misses. The median for 140,000 original classifications and one pass over the additional 16 cases was 43.179 ms over seven samples, including process startup. This tiny corpus measures label recognition only.
- The SDK benchmark built 5,002 nodes with 4,999 dependency assertions. Each mode queried 51 different roots at depth 5 after a separate initial query. Fresh sessions include index teardown. The same-session case retains the index until drop. The whole benchmark process reached a reported 11,856 KiB peak RSS, including the graph and temporary allocations. It excludes rendering and storage.

| Query | Fresh session median | First query in retained session | Retained median | Retained p95 |
| --- | ---: | ---: | ---: | ---: |
| Bidirectional lineage | 3.980 ms | 3.947 ms | 8.823 µs | 90.945 µs |
| Impact | 2.592 ms | 1.765 ms | 3.205 µs | 3.836 µs |

### Metadata scale

The [optional scale benchmark](rust-migration.md#optional-scale-benchmark) used synthetic empty files, one percent with a JSON extension. These earlier measurements at 21cbc61 are individual runs, with setup and cleanup excluded. Projection includes graph construction and the in-memory typed transport round trip. It excludes database writes. The largest tier ran as two disjoint sets of 500 directories. A separate attempt at the entire tree reached 1,000,000 visits, including directory entries, and correctly returned incomplete coverage.

| Files | Scans | Scan time | Projection time | Candidates |
| ---: | ---: | ---: | ---: | ---: |
| 10,000 | 1 | 235 ms | 1 ms | 100 |
| 100,000 | 1 | 2,443 ms | 19 ms | 1,000 |
| 1,000,000 | 2 | 20,438 ms | 156 ms | 10,000 |

## Dependency review

The official rustup installer checksum and signed Debian repository indexes were checked at provisioning. Cargo.lock pins 230 registry packages including test and non-host dependencies. All 230 cached archives matched the SHA-256 values in the lock. Regeneration offline from the versioned vendor directory produced an identical lockfile. Local vendor sources and native tools remain outside the repository. No third-party binaries are redistributed.

| Direct dependency | Review |
| --- | --- |
| serde 1.0.230, serde_json 1.0.157 | MIT or Apache-2.0. Typed, closed-field decoding and bounded graph input. Serde derives run during the build. |
| chrono 0.4.46 | MIT or Apache-2.0. Standard library only, no clock or OS timezone feature. CLI run timestamps come from SystemTime. |
| libc 0.2.191 | MIT or Apache-2.0. Review unsafe Linux ABI calls with each kernel or crate upgrade. |
| rusqlite 0.40.2 | MIT. Bundled SQLCipher, backup and checked unsigned conversion. Track native SQLCipher, embedded SQLite and OpenSSL patches separately. |
| getrandom 0.4.4, zeroize 1.9.2, hmac 0.12.1, sha2 0.10.9 | MIT or Apache-2.0. OS randomness, best-effort Rust buffer clearing and path comparisons only. The pinned RustCrypto versions have newer major or minor lines. Review coordinated upgrades before distribution. |
| tokio-postgres 0.7.19, tokio 1.54.2 | MIT or Apache-2.0 for the driver, MIT for Tokio. Separate broker only, raw preconnected stream and current-thread reactor. No PostgreSQL driver or Tokio in the discovery CLI dependency tree. Review protocol parsing, authentication and runtime dependencies on upgrade. |
| x509-parser 0.18.1, data-encoding 2.11.1 | MIT or Apache-2.0 for the parser and MIT for the decoder. Bounded DER and strict PEM framing. Review ASN.1 limits, supported algorithms and path validation separately. |
| ring 0.17.14, rcgen 0.14.7 | ring is transitive with Apache-2.0 and ISC obligations. Review native code on every architecture. rcgen is MIT or Apache-2.0 and test-only. Review updates to the pinned fixture generator. |
| yaml-rust2 0.13.2, toml 1.2.3+spec-1.1.0 | MIT or Apache-2.0. Selected for event and Serde interfaces. Review nesting, implicit allocations and evolving syntax on upgrades. Restrict both to the sealed synthetic experiment. |
| egui 0.31.1 | MIT or Apache-2.0. Earlier compatible line with default features disabled except bundled fonts. Review newer releases and font parsing. Font redistribution adds OFL-1.1 and Ubuntu-font-1.0 obligations. |
| jsonschema 0.46.10 | MIT. Development only, default features disabled to omit file and HTTP retrieval. Reassess newer compatible versions and transitive regex and Unicode dependencies before release. |

The Cargo metadata review found permissive options including MIT, Apache-2.0, Unicode-3.0, MIT-0 and Zlib. Preserve required notices. Check SQLCipher Community, OpenSSL, native SQLite, PostgreSQL and dynamically linked libseccomp licensing independently before packaging. Registry hashes establish consistency with the lock, not author trust. No current offline RustSec advisory database or independent maintainer audit was available. Advisory review, SBOM, signed artifacts, reproducibility across machines and a distribution license remain open.

## Storage semantics

- The CLI projects recognized profiles through ds-discovery into a validated graph. The source represents the selected scope as a whole. A locator is the zero-based index of a candidate in that snapshot's sorted inventory. A new snapshot starts a new namespace. Never join these ordinals across runs or infer copying, identity, ownership, authentication or rotation from them.
- Use only opaque, nonsensitive domain and run identifiers. Timestamps reflect scan start and final observation projection. Coverage refers to metadata traversal. Only complete or partial coverage and profile evidence persist. Version 2 also preserves skip counts and protected location comparisons. The default CLI snapshot excludes paths. The original, path-bearing inventory port remains in memory.
- Use a separate absolute local directory per domain with mode 0700 owned by the invoking unprivileged user. The directory must initially be empty. Ancestors must be trusted, without symlink components. SQLite uses a single 0600 file, NOFOLLOW, private cache, trusted schema disabled, in-memory temp storage and full synchronous writes. Local snapshots use migrations 0002 through 0005. Version 3 adds review events. Reads check application ID, format version, domain, mode and graph integrity.
- The initial 80f1bcf database was plaintext. Current snapshots use SQLCipher as described in [catalog storage](catalog.md). Require encrypted local storage with trusted processes and backups. Rollback resistance, automatic retention and automatic repair remain open. Do not copy a live database or delete an unexpected journal. Close writers and preserve the directory for offline recovery review. Sidecars cause refusal. Only encrypted v2 to v3 copy migration was exercised. Plaintext imports remain unsupported.
- The PostgreSQL test feature accepts only the trusted binary directory. It creates a private cluster with peer authentication, disables TCP, clears inherited client configuration and stops the server. It exercises SQL with the installed PostgreSQL tools and the [isolated persistence worker](postgres.md). The unreleased PostgreSQL schema uses occurrence ordinals instead of reversible paths.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-storage -p ds-pg-store --features postgres-synthetic --test postgres_synthetic --test broker
```

## Mandatory local work before expanding access

1. Reproduce the Linux guard tests outside the cloud sandbox. Validate Landlock availability, bind and automount changes, mount races, inherited pipes and terminals, descriptor isolation, hard timeouts and memory pressure. Reject privileged execution. Review the worker input and output boundaries independently.
2. Keep content reads, unlock and correlation disabled until the security gates pass. Exercise adversarial parser corpora and canary checks before trusting any detector. No LAN, overlay or production database is needed for current checks.
3. Review encrypted storage, tamper detection, crash recovery, backup and restore, domain authorization, retention and deletion. Independently review the experimental PostgreSQL broker with least privilege, typed projections, peer identity, rejected destinations and no fallback. Private TCP also needs route and destination confinement, verified TLS and authorization. Keep public endpoints unsupported.
4. Repeat [offline checks](rust-migration.md), dependency review and performance tests on target hardware. Verify the private disclosure channel before a release. No claim of production readiness.

## Development still open

These are engineering tasks in addition to the machine-specific checks. PostgreSQL graph parity, general event replay beyond reviews and identity declarations, automatic reconciliation across renames, broader synthetic format corpora, vault connectors, PKI trust evaluation, reviewed correlation, desktop integration and signed packaging remain incomplete. Keep them separate from local test sign-off. No production source, vault or real network is required for the tests above.
