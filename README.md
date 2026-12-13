# dumbest-security

An experimental Rust CLI and workspace for offline security asset lineage. **Use synthetic data only.** Linux x86_64 is the only supported development target. The scanner inventories file metadata under explicit local scopes. It never opens a regular target for content detection. Every regular file counts towards coverage, including files with no known extension.

## Try the synthetic graph

Start from an unprivileged account, trusted checkout and [pre-provisioned toolchain](docs/rust-migration.md). No server or network is needed.

```sh
cargo build --workspace --offline --locked
target/debug/dumbest-security --help
target/debug/dumbest-security profiles
target/debug/dumbest-security demo overview
target/debug/dumbest-security demo catalog
target/debug/dumbest-security demo find asset.
target/debug/dumbest-security demo identity occ.copy
target/debug/dumbest-security demo plan asset.a rotate
target/debug/dumbest-security demo impact asset.a
target/debug/dumbest-security demo impact-diff asset.a 2025-12-31T23:59:59Z 2026-01-01T00:00:00Z
target/debug/dumbest-security demo lineage v.a2 --as-of 2026-01-01T12:00:00Z
target/debug/dumbest-security demo timeline asset.a 2025-12-31T00:00:00Z 2026-01-02T00:00:00Z
target/debug/dumbest-security demo review 2026-01-01T12:00:00Z
```

The embedded graph records an inferred consumer of the newer version and reuse across two distinct assets. Impact from `asset.a` reaches `workload.demo` without a confirmed path. Reuse alone does not propagate impact to `v.b1`. Historical lineage filters assertions and omits untimed structure. Timeline reports changes within one snapshot. Add `--known-at 2025-12-31T23:59:59Z` to the timeline example to exclude evidence observed in 2026.

## Scan to SQLite

The example uses the repository's synthetic JSON fixture as a file, with an empty private catalog under the local build directory. Use a fresh directory per domain on an encrypted, nonsynchronized volume. Keep it outside the scan scope.

```sh
key_dir="$(mktemp -d "$PWD/target/keys.XXXXXXXX")"
target/debug/dumbest-security init-key "$key_dir"
catalog_dir="$(mktemp -d "$PWD/target/catalog.XXXXXXXX")"
target/debug/dumbest-security scan --summary --save "$catalog_dir" "$key_dir" domain.lab run1 fixtures/graph-v1.json
target/debug/dumbest-security overview "$catalog_dir" "$key_dir" domain.lab run1
target/debug/dumbest-security catalog "$catalog_dir" "$key_dir" domain.lab run1
target/debug/dumbest-security lineage "$catalog_dir" "$key_dir" domain.lab run1 occ.00000
target/debug/dumbest-security impact "$catalog_dir" "$key_dir" domain.lab run1 source.scan
target/debug/dumbest-security review "$catalog_dir" "$key_dir" domain.lab run1 2026-12-13T23:59:59Z
target/debug/dumbest-security history "$catalog_dir" "$key_dir" domain.lab
target/debug/dumbest-security verify "$catalog_dir" "$key_dir" domain.lab
```

Only the filename supplies evidence. The expected result is a structured configuration candidate with an unknown version. The embedded demo and scanned catalog have separate evidence modes. Use a new run ID for each scan. Catalog pages accept an optional exclusive `after_id` cursor.

- `scan --summary` omits paths and filenames. Plain `scan` and `scan --plan` include reversible path bytes in hexadecimal. Treat stdout as sensitive. Plans only check lexical and mount policy.
- `--max-candidates N` limits the number of distinct routed paths. Saving or emitting a projection sets a ceiling of 19,999. Exceeding it returns a partial result. To compare two saved scans use [reconcile and the review filters](docs/catalog.md#reconcile-recorded-locations).
- `--max-bytes N` limits the cumulative logical file sizes considered for routing, including hard links and unknown files. The boundary visit is counted and skipped with partial coverage if it would exceed the limit. No file contents are read. Optional `--progress` writes counts to stderr every 256 visits and when traversal finishes. The exit code reports whether saving also succeeded.
- Scan exit status 0 indicates complete metadata coverage within the requested scope. Status 2 indicates partial coverage, including skipped entries or cooperative cancellation. Status 1 indicates refusal or failure. A partial scan can be saved with its coverage flag.
- The [local identity journal](docs/catalog.md#declared-asset-and-version-membership) groups explicitly declared occurrences across runs with corrections and withdrawals. Encrypted catalog versions 2 and 3 require a verified copy to version 4 before further writes.
- SQLite is the default catalog. Without `--save` the scanner writes no catalog. A saved graph contains opaque occurrence IDs, profile rules and run times. See [encrypted storage and backups](docs/catalog.md) and [validation limits](docs/validation.md). A separate [PostgreSQL process](docs/postgres.md) supports synthetic coverage and bounded filename projections over an explicitly selected local Unix socket.
- Content hints run only in a sealed synthetic test process. No vault access, credential verification, remote APIs, telemetry, automatic updates, hosted CI or external AI.

## Design and verification

- [Build, tests and Python migration evidence](docs/rust-migration.md)
- [Local SDK, change reviews and desktop widget](docs/local-queries.md)
- [Validation results, dependencies and pending local work](docs/validation.md)
- [File profiles and format experiments](docs/file-profiles.md)
- [Bounded metadata-only directory watch](docs/watch.md)
- [Sealed public certificate and CSR tests](docs/pki.md)
- [Rust and persistence ADR-007](docs/rust-storage-architecture.md)
- [Offline policy ADR-006](docs/offline-policy.md)
- [Architecture and reuse](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Graph contract](docs/contract.md)
- [Reference resolution and governance](docs/reference-governance.md)
- [Roadmap](https://github.com/PedroMglo/dumbest-security/issues)
