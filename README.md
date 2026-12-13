# dumbest-security

Local-first security asset discovery, catalog and evidence-based lineage. Independent of other projects.

**Development preview:** the initial implementation is an offline, metadata-only inventory of explicitly authorized files/directories on POSIX systems (Linux first). It classifies candidate asset files by name, not by contents. It does NOT detect actual passwords, unlock vaults, resolve dependencies, or modify files yet. Do not rely on it as a security audit.

## Try the reference CLI

Requires Python 3.11+ with POSIX descriptor-relative filesystem APIs; no runtime dependencies.

```sh
python3 -m dumbest_security scan --plan ./example
python3 -m dumbest_security scan ./example
python3 -m dumbest_security scan --no-recursive ./example ./example/config.env
python3 -m unittest discover -s tests -v
```

Paths must be explicitly provided. The default limits are 10,000 entries, 32 directory levels and 30 seconds; skipped paths and budget exhaustion are reported. This is not a full-system scan. Reports contain paths that may be sensitive; keep them local. No input file contents are opened or read.

## Design

- [Architecture and reuse decisions](docs/architecture.md)
- [Threat model and security gates](docs/threat-model.md)
- [Versioned graph contract](contracts/graph-v1.schema.json) and [synthetic example](fixtures/graph-v1.json)
- [Contract semantics and migration](docs/contract.md)
- [Roadmap](https://github.com/PedroMglo/dumbest-security/issues)

Read-only by default. Local scanners do not verify credentials against remote services. Secret values never belong in the catalog or diagnostics. Metadata and filenames may themselves be sensitive. All tests must use synthetic fixtures.

The reference Python implementation is deliberately replaceable; the production language decision remains open pending benchmarks. License selection pending dependency review and owner confirmation.
