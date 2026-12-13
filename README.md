# dumbest-security

Rust-native security asset lineage. All discovery and secret processing offline. SQLite by default; optional PostgreSQL on an explicitly configured private network (LAN or Tailscale) through a separate restricted persistence adapter, once implemented and validated. No public endpoints, telemetry, online verification or cloud integration.

**Experimental Rust build for synthetic data only.** See [local checks and migration evidence](docs/rust-migration.md).

## Local development (pre-provisioned dependencies only)

```sh
cargo build --workspace --offline --locked
cargo fmt --all -- --check
cargo check --workspace --offline --locked --all-targets
cargo test --workspace --offline --locked
```

The native CLI accepts explicit file/directory targets and a plan, for synthetic fixtures only. The `profiles` command lists the [versioned file-profile registry](docs/file-profiles.md). Unknown files are not treated as clean; content detection is not enabled. Linux x86_64 first; mandatory seccomp guard. No content scanning. The first SQLite adapter is in-memory only; PostgreSQL schemas are drafts and no database communication is implemented. A Rust graph validator, evidence-aware lineage/impact engine, paginated catalog query and domain-scoped graph snapshot store are also present as experimental components.

## Architecture and security

- [Rust and persistence ADR-007](docs/rust-storage-architecture.md)
- [Offline policy](docs/offline-policy.md)
- [Architecture and reuse](docs/architecture.md)
- [Threat model](docs/threat-model.md)
- [Graph contract](contracts/graph-v1.schema.json)
- [Roadmap](https://github.com/PedroMglo/dumbest-security/issues)

Use only synthetic fixtures in development and tests. No hosted CI or dependency download. Never publish real security metadata or scan results.

See [reference resolution and governance](docs/reference-governance.md) for the draft pure Rust rules; no real configuration parsing or automated remediation is enabled.
