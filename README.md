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

## Install the local preview

Use the [pre-provisioned toolchain](docs/rust-migration.md) and choose a fresh, trusted local installation prefix. The desktop build additionally needs Wayland client development files and libxkbcommon at runtime. Start the window from a trusted local Wayland session.

```sh
mkdir -p dist
prefix="$(mktemp -d "$PWD/dist/preview.XXXXXX")"
cargo install --offline --locked --path crates/cli --root "$prefix"
cargo install --offline --locked --path crates/desktop --features native-window --root "$prefix"
install -Dm644 crates/desktop/assets/org.dumbestsecurity.Desktop.desktop \
  "$prefix/share/applications/org.dumbestsecurity.Desktop.desktop"
"$prefix/bin/dumbest-security" doctor
"$prefix/bin/dumbest-security-desktop" --demo
```

The optional PostgreSQL broker can be installed into the same prefix with `cargo install --offline --locked --path crates/pg-store --root "$prefix"`. That build uses the local Unix socket. The [private TCP preview](docs/postgres.md#private-tcp-preview) has a separate build feature and command for synthetic testing.

For a reproducibility check, a staged install with remapped build paths and a deterministic local archive, see [Build and verify a local preview](docs/local-preview.md).

Use the installed CLI to feed a synthetic snapshot directly into the read-only window.

```sh
"$prefix/bin/dumbest-security" scan --snapshot fixtures/graph-v1.json |
  "$prefix/bin/dumbest-security-desktop" --snapshot
```

The [synthetic identity snapshot](docs/catalog.md#open-an-identity-page-in-the-desktop-explorer) opens an asset's effective membership, lineage and potential impact in the same desktop explorer.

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
- A summary without `--save` counts distinct paths using a compact in-memory index with a 24 MiB accounting limit. The index shares directory names across files and reports `summary_index_limit` if it reaches its limit. A path-bearing inventory uses its own 8 MiB limit for retained path bytes.
- The default registry retains eligible regular files even when their names match no profile. The `profiles` command reports the active registry version. These occurrences carry metadata evidence. Follow the [unprofiled file workflow](docs/file-profiles.md#inventory-unprofiled-files) to bind independently observed format evidence to an explicitly selected synthetic file.
- `--max-candidates N` limits the number of distinct routed paths. Saving or emitting a projection sets a ceiling of 19,999. Exceeding it returns a partial result. To compare two saved scans use [reconcile and the review filters](docs/catalog.md#reconcile-recorded-locations).
- `--max-bytes N` limits the cumulative logical file sizes considered for routing, including hard links and unknown files. The boundary visit is counted and skipped with partial coverage if it would exceed the limit. No file contents are read.
- A scan stopped by an interruption, limit or scope change records the first stop as `stopped_by` in the report, summary and saved coverage. Earlier records may only have the broader skip reason. `--progress` writes counts to stderr every 256 visits and when traversal finishes. The final event reports candidates discarded during verification in `verification.discarded_candidates` and requested scopes rejected at publication in `verification.rejected_scopes`. It includes `verification.rejected_subtrees` when final checks reject nested directories and discard their branches. These counts can accompany a stop reason. A candidate confirmed through another scope is counted among the retained candidates.
- Scan exit status 0 indicates complete metadata coverage within the requested scope. Status 2 indicates partial coverage, including skipped entries or cooperative cancellation. Status 1 indicates refusal or failure. A partial scan can be saved with its coverage flag.
- The [local identity journal](docs/catalog.md#declared-asset-and-version-membership) groups explicitly declared occurrences across runs with corrections and withdrawals. Encrypted catalog versions 2 and 3 require a verified copy before further writes.
- SQLite is the default catalog. Without `--save` the scanner writes no catalog. A saved graph contains opaque occurrence IDs, profile rules and run times. See [encrypted storage and backups](docs/catalog.md) and [validation limits](docs/validation.md). A separate [PostgreSQL process](docs/postgres.md) stores explicitly selected synthetic metadata over a checked local Unix socket.
- The [sealed format commands](docs/file-profiles.md#isolated-format-experiment), [configuration reference preview](docs/reference-governance.md#try-a-sealed-configuration-batch), [public PKI commands](docs/pki.md), [OpenSSH public-key inventory](docs/ssh.md) and [vault metadata preview](docs/vault-snapshots.md) accept synthetic inputs on an anonymous pipe. A separate [single-file experiment](docs/file-profiles.md#classify-one-synthetic-local-file) classifies one explicitly selected synthetic fixture. The file scanner remains metadata-only.
- [Capture and observe formats](docs/catalog.md#capture-and-observe-formats-in-one-command) saves the metadata inventory and dispatches isolated content workers for bounded batches of verified files. A [credential survey](docs/catalog.md#assess-all-credential-rules-in-one-capture) evaluates the saved observations across the capture and reports the limits of each rule.

`scan-partitions -- DIRECTORY` checks one level of an authorized directory. It proposes a recursive scan per subdirectory and batches up to 128 direct regular files, with a separate limit on the size of each batch. The output contains reversible paths and belongs in the local session. Exit status 2 means the listing had skips or hit a limit. Each returned entry is a separate selection for `scan --partition-json`.

```sh
status=0
plan=$(dumbest-security scan-partitions -- "$directory") || status=$?
if [ "$status" -eq 0 ] || [ "$status" -eq 2 ]; then
  if partition=$(jq -ce '.partitions[0]' <<< "$plan"); then
    dumbest-security scan --summary --partition-json "$partition"
  fi
fi
```

Use `scan-partitions --partition-json "$partition"` to split an oversized recursive selection one level further. A file batch checks only its exact file targets. A path that has become a directory is skipped. Use a separate run ID for each selection you save or pass the selection to the [verified format capture and resume commands](docs/catalog.md#capture-or-resume-a-partition).

For a synthetic plan, [`capture-partitions`](docs/catalog.md#capture-a-partition-plan-as-a-batch) runs the selections in order and resumes from observations already committed to the catalog.
Use [`--page-size`](docs/catalog.md#capture-pages-from-a-wide-partition-plan) to produce bounded plans from one listing when the frontier has many partitions.
Use [`scan-partitions --summary`](docs/catalog.md#measure-metadata-coverage-across-all-planned-partitions) for aggregate metadata coverage of all retained selections.
Add [`--filename-profiles`](docs/catalog.md#count-candidate-paths-by-filename-profile) to the direct or partitioned summary to count candidate paths by their filename profile.

- The [OpenSSH configuration workflow](docs/ssh.md#bind-openssh-file-references-to-a-saved-capture) links identity, certificate and trust-file declarations to verified file occurrences in the same capture. It preserves the `Host` and `Match` blocks for local coverage and impact queries.

## Design and verification

- [Build, tests and Python migration evidence](docs/rust-migration.md)
- [Local SDK, change reviews and desktop widget](docs/local-queries.md)
- [Validation results, dependencies and pending local work](docs/validation.md)
- [File profiles and format experiments](docs/file-profiles.md)
- [Bounded metadata-only directory watch](docs/watch.md)
- [Sealed public certificate and CSR tests](docs/pki.md)
- [Sealed OpenPGP public-key inventory](docs/openpgp.md)
- [Rust and persistence ADR-007](docs/rust-storage-architecture.md)
- [Offline policy ADR-006](docs/offline-policy.md)
- [Architecture and reuse](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Graph contract](docs/contract.md)
- [Reference resolution and governance](docs/reference-governance.md)
- [Synthetic credential reuse and saved reports](docs/credential-reuse.md)
- [Roadmap](https://github.com/PedroMglo/dumbest-security/issues)
