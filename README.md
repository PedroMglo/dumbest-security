# dumbest-security

**Rust-native, offline discovery** and security asset lineage. SQLite default; opt-in native PostgreSQL storage planned under a separate security boundary. No cloud, telemetry, remote validation or automatic uploads. See [mandatory offline policy](docs/offline-policy.md). Independent of other projects.

**Development preview:** the initial implementation is an offline, metadata-only inventory of explicitly authorized files/directories on Linux (mandatory kernel-level network guard). It classifies candidate asset files by name, not by contents. It does NOT detect actual passwords, unlock vaults, resolve dependencies, or modify files yet. Do not rely on it as a security audit.

## Legacy preview (not the supported Rust product)

Requires locally pre-provisioned Python 3.11+ and compatible libseccomp.so.2 on Linux. No online installation or runtime network access. Start from a trusted local checkout; the scanner refuses to run without the offline guard.

```sh
python3 -E -S -B -m dumbest_security scan --plan ./example
python3 -E -S -B -m dumbest_security scan ./example
python3 -E -S -B -m dumbest_security scan --no-recursive ./example ./example/config.env
python3 -E -S -B -m unittest discover -s tests -p test_offline.py -v
python3 -E -S -B -m unittest discover -s tests -p test_scanner.py -v
```

Paths must be explicitly provided. The default limits are 10,000 entries, 32 directory levels and 30 seconds; skipped paths and budget exhaustion are reported. This is not a full-system scan. Reports contain paths that may be sensitive; keep them local. No input file contents are opened or read.

## Design

- [Architecture and reuse decisions](docs/architecture.md)
- [Threat model and security gates](docs/threat-model.md)
- [Versioned graph contract](contracts/graph-v1.schema.json) and [synthetic example](fixtures/graph-v1.json)
- [Contract semantics and migration](docs/contract.md)
- [Roadmap](https://github.com/PedroMglo/dumbest-security/issues)

Read-only by default. Network communication is forbidden, not a configurable feature. Remote/unknown mounts are excluded. No hosted CI or dependency download during execution or tests. Use a local unsynchronized workspace and trusted local output. Secret values never belong in the catalog or diagnostics. Metadata and filenames may themselves be sensitive. All tests must use synthetic fixtures.

Rust is the sole first-party implementation language. The Python preview is retained temporarily as migration evidence; no new Python functionality. See [ADR-007](docs/rust-storage-architecture.md). Native SQLite/PostgreSQL adapters and Rust migration are planned, not implemented yet. License selection pending dependency review and owner confirmation.
