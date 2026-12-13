# Architecture and initial ADRs (2026-12-13)

Status: proposed, except the executable reference slice. No comparative benchmarks have been run.

## Product boundary

A security asset provenance catalog and dependency graph, not a secrets manager, credential verifier, endpoint agent with unrestricted privileges, or generic vulnerability scanner. File/directory/repository/authorized-system/vault/storage targets share the same contract. Standalone operation must not require a cloud service or another project.

Source adapters -> scoped scan planner -> detector/metadata adapter -> sanitization boundary -> observations -> identity resolution -> evidence-bearing graph -> local catalog -> queries and governance. Distributed sync is an optional sanitized metadata projection, never a transport for raw secrets.

## Research and reuse matrix

| Project | License (upstream declaration; verify pinned release) | Reuse decision |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Benchmark offline directory/Git scanning; project says feature-complete, security fixes only. External adapter, not core. |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | [MIT](https://github.com/betterleaks/betterleaks/blob/main/LICENSE) | Priority candidate alongside Gitleaks; pin a reviewed release, disable validation, analysis, revocation and network access. v1/v2 contracts differ. |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | AGPL-3.0 | Compare detector coverage; optional isolated executable only after license review. No live verification. |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | Apache-2.0 | Evaluate directory/container cryptographic inventory and CBOM ingestion; isolate config writes and sanitize all output. |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | Apache-2.0 | Evaluate source crypto dependency extraction and interoperability. |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | GPL-2 or GPL-3, third-party notices | Metadata-first connector; explicit unlock; no broad export or linkage until review. |
| [OpenBao](https://github.com/openbao/openbao) | MPL-2.0 | Optional provider API metadata/audit connector; not a mandatory runtime. |
| [GitGuardian NHI](https://docs.gitguardian.com/nhi-governance/discover-your-nhis) | Commercial reference | Compare graph UX and governance semantics, not an embedded component. |
| [W3C PROV](https://www.w3.org/TR/prov-dm/) / [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) | Standards | Map provenance and crypto inventory; extend for evidence, occurrences, observations and time. |

Storage comparison: [SQLite recursive CTEs](https://www.sqlite.org/lang_with.html) support graph traversal without a separate service. [Neo4j/Cypher](https://neo4j.com/docs/getting-started/cypher/) provides native graph patterns and is a future benchmark candidate, but requires another runtime and edition/license review. PostgreSQL is the optional multi-host relational backend; no graph vendor dependency in the MVP. Evaluate representative cyclic impact queries, temporal filters, indexing and concurrency before changing this decision.

A process boundary alone does not establish license compatibility or security isolation. Pin versions, inspect transitive dependencies and redistribution conditions before adoption. External engines are evaluated with synthetic data and a denied network; never persist raw detector JSON or logs. No detector installed by this commit. Betterleaks upstream documents optional active verification, account analysis and revocation: these capabilities must never be enabled by discovery adapters. Do not rely on defaults alone; sanitize environment, restrict rule/config selection, and deny egress at the worker boundary. Evaluate its published performance claims independently on our synthetic corpus.

## ADR-001: language

Use a dependency-free Python reference CLI to establish behavior and fixtures quickly. Rust is a candidate for the production collector and core, not a confirmed choice. Compare Rust/Python and optionally Go with identical synthetic workloads: throughput, RSS, CPU, startup, parser safety, packaging, Windows/macOS portability, and cancellation behavior. Keep the data and plugin contracts language-independent. Avoid a dual-language runtime until justified.

## ADR-002: extension and security boundary

Use versioned, explicit capability contracts. Built-in adapters first; optional out-of-process plugins later with allowlisted input, bounded resource use and OS-enforced isolation. Validate typed output and sanitize before persistence. Plugins must not write directly to the catalog. In-process plugins and untrusted executable configuration are not accepted in the MVP.

## ADR-003: storage

SQLite first, with migrations and restrictive access; PostgreSQL optional when cross-host sync is justified. Relational edges and bounded recursive queries first; graph DB/event broker only after benchmarks. Catalog not on any workload's critical path.

## ADR-004: licensing

Apache-2.0 is a candidate, pending owner approval and pinned integration license analysis. Do not redistribute third-party binaries or libraries until reviewed. No external runtime dependencies in the reference slice.

## ADR-005: provenance and identity

An asset, its version, a storage occurrence and an observation are distinct. A file name is a candidate, not proof of content. Equal values are not proof of shared identity or copying. No inferred consumer becomes confirmed just because its file was opened. See [contract](contract.md).

## Implementation gates

1. Synthetic filesystem inventory and strict graph contract.
2. Offline detection comparison, isolated adapters, safe scan coverage.
3. Catalog and lineage vertical slice with KeePass and certificates.
4. Continuous observation, temporal lineage and impact analysis.
5. Distributed architecture, interoperability and hardened releases.

Benchmarks: fixed generated datasets with ground truth; capture missed assets, false positives, wall/CPU time, peak RSS, bytes visited, incomplete coverage and canary disclosure. No production claims before these measurements.
