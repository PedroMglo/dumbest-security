# Rust foundation migration (draft, not production-enabled)

The owner mandates Rust for all first-party executable code. This branch introduces the Rust workspace with typed metadata, Linux isolation, descriptor-anchored filename inventory, a CLI and a backend-neutral persistence port. SQLite is the default backend direction; the initial adapter is **in-memory only**. PostgreSQL has a matching draft migration, not an enabled client or network path. No real inventory should be processed.

## Workspace

- domain: typed candidate inventory and coverage, no raw secret values.
- isolation: mandatory Linux x86_64 kernel syscall filter via the installed libseccomp ABI, conservative mount policy, inherited descriptor checks.
- discovery: local metadata-only inventory; no regular file content access.
- cli: scan/plan, explicit scope, no network configuration.
- storage: typed storage port and transactional in-memory SQLite; SQL migration for PostgreSQL schema parity.

The small initial dependency choices (serde, serde_json, libc and rusqlite) are provisional; synchronous rusqlite avoids pulling in an async runtime for SQLite. PostgreSQL client selection and isolated broker implementation are pending. The FFI uses installed libseccomp, not a bespoke syscall-number table. All new first-party executable code and tests are Rust. SQL and JSON are declarative contracts.

## Offline validation gate

This change was prepared without Rust/Cargo available in the editing environment. **Not compiled or executed.** Do not merge or scan real data before local review. Use a pre-provisioned trusted Rust >=1.85 toolchain, locally verified crate cache, SQLite >=3.37 with development headers, libseccomp development package, and local nonsynchronized checkout. Do not fetch missing dependencies. Cargo offline mode is configured. The lockfile cannot be generated or verified here; after dependency/license review, generate it locally and commit the reviewed lockfile.

    cargo generate-lockfile --offline
    cargo fmt --all -- --check
    cargo check --workspace --offline --locked --all-targets
    cargo test --workspace --offline --locked

Run synthetic tests only, on a dedicated local Linux machine; no hosted CI. Validate all legacy safety regression cases in Rust before removing the Python reference from the working tree. Test missing isolation, inherited descriptors, symlink ancestors, unreadable files, file races, hardlinks, mount changes, budgets and cancellation. The current CLI's cancellation token is not wired to OS signals. The initial Rust mount policy and procfs anchors do not prove containment against malicious host mount changes or externally synchronized storage. Standard output may be captured by the host. No production guarantee.

The full graph JSON Schema and fixtures remain in the repository. Rust validation of the graph contract, content detectors, persistent protected on-disk SQLite, and the isolated same-host/private LAN/Tailscale PostgreSQL adapter are subsequent increments. No TCP, DNS, HTTP or other network client added by this branch. Private PostgreSQL is permitted only through the separate restricted persistence boundary after validation (ADR-007).

Do not delete the legacy Python files before Rust parity tests pass. No new Python functionality is permitted. Preserve only history after migration.

## Lineage and snapshot increment

The new ds-domain graph module decodes bounded, closed-field graph-v1 records, validates unique identifiers, domain boundaries, typed endpoints, version ordinals, evidence references and timestamps. Synthetic evidence is rejected in catalog mode. It deliberately refuses unsupported confirmed assertions (e.g. observed file access is not evidence of password use). The chrono candidate is restricted to RFC3339 parsing with no clock or OS timezone features; review dependencies before lockfile generation.

The ds-lineage crate provides bounded bidirectional neighborhoods, as-of assertion filtering, conservative all-known-evidence impact analysis and paginated catalog search. Reuse/copy/rotation alone does not propagate impact. Structural associations are separate from assertions. Historical queries omit unversioned structural associations, and no query proves absence of consumers.

The new GraphStoragePort and SqliteGraphCatalog provide an independent in-memory, domain/mode-scoped immutable snapshot store with canonical order, idempotent retries, parameterized SQL and revalidation on read. This is a draft snapshot format, not a normalized graph database or a protected persistent catalog. PostgreSQL has the corresponding draft schema only. No scan-to-graph bridge or network communication was enabled. All new code and tests are Rust. No Cargo compilation/test results yet; do not merge before local validation.

## File profiles and governance increment

The versioned file profile registry selects metadata candidates and records unmatched regular-file visits (not clean files). The new native `profiles` command lists static rules only. Reference resolution uses scoped opaque identifiers and evidence to propose inferred relationships; it reads no configurations. The ds-governance crate adds explicit-time lifecycle evaluation and deterministic bounded review findings over validated graph snapshots. These are uncompiled synthetic-only drafts; actual content parsing, alerting, remediations and protected persistence remain gated. See docs/file-profiles.md and docs/reference-governance.md.
