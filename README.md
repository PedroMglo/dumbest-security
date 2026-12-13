# dumbest-security

Local-first security asset discovery, catalog and evidence-based lineage.

**Status:** early development; no production security guarantees. The project is independent of any other repository and does not replace a password manager.

The first vertical slice is a metadata-only inventory for explicitly authorized files and directories. Later increments add content detectors, persistent catalog, KeePass, certificate parsing, evidence-aware graph, runtime observation and distributed collectors. See [the issue roadmap](https://github.com/PedroMglo/dumbest-security/issues).

Security principles: read-only discovery, no secret values in reports or logs, no credential verification or network traffic by local scanners, no implicit vault unlock, and no inferred relationship presented as proof. Metadata and filenames may themselves be sensitive. Never publish real scan output.

Development uses synthetic test fixtures only. Linux is the initial validation platform; portability is a design constraint.
