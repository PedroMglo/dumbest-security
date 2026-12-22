# Architecture and initial ADRs (2026-12-13)

Status: Rust-native and pluggable storage direction accepted in [ADR-007](rust-storage-architecture.md). The retired Python prototype remains in Git history. [Validation](validation.md) records the synthetic benchmark comparisons and their scope. [ADR-006: offline-only](offline-policy.md) is mandatory and overrides prior network-capable designs.

## Product boundary

A security asset provenance catalog and dependency graph, not a secrets manager, credential verifier, endpoint agent with unrestricted privileges, or generic vulnerability scanner. File/directory/repository/authorized-system/vault/storage targets share the same contract. Discovery and processing must never use network services. Optional PostgreSQL persistence is isolated and governed by ADR-007.

Source adapters -> scoped scan planner -> detector/metadata adapter -> sanitization boundary -> observations -> identity resolution -> evidence-bearing graph -> local catalog -> queries and governance. There is no network sync. A future multi-host mode may import manually transferred, encrypted, sanitized offline bundles, subject to explicit approval.

## Research and reuse matrix

| Project | License (upstream declaration; verify pinned release) | Reuse decision |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Benchmark offline directory/Git scanning; project says feature-complete, security fixes only. External adapter, not core. |
| [Betterleaks](https://github.com/betterleaks/betterleaks) | [MIT](https://github.com/betterleaks/betterleaks/blob/main/LICENSE) | Priority candidate alongside Gitleaks; pin a reviewed release, disable validation, analysis, revocation and network access. v1/v2 contracts differ. |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | AGPL-3.0 | Compare detector coverage; optional isolated executable only after license review. No live verification. |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | Apache-2.0 | Evaluate directory/container cryptographic inventory and CBOM ingestion; isolate config writes and sanitize all output. |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | Apache-2.0 | Evaluate source crypto dependency extraction and interoperability. |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | GPL-2 or GPL-3, third-party notices | Metadata-first connector; explicit unlock; no broad export or linkage until review. |
| [OpenBao](https://github.com/openbao/openbao) | MPL-2.0 | Offline import of explicitly supplied local metadata/audit snapshots only; no provider API connection. |
| [GitGuardian NHI](https://docs.gitguardian.com/nhi-governance/discover-your-nhis) | Commercial reference | Compare graph UX and governance semantics, not an embedded component. |
| [W3C PROV](https://www.w3.org/TR/prov-dm/) / [CycloneDX CBOM](https://cyclonedx.org/capabilities/cbom/) | Standards | Map provenance and crypto inventory; extend for evidence, occurrences, observations and time. |

Storage comparison: [SQLite recursive CTEs](https://www.sqlite.org/lang_with.html) support graph traversal without a separate service. [Neo4j/Cypher](https://neo4j.com/docs/getting-started/cypher/) provides native graph patterns and is a future benchmark candidate, but requires another runtime and edition/license review. SQLite is the default local backend; PostgreSQL is the first native alternative through the storage port and ADR-007. No graph service or automatic multi-host sync. Evaluate representative cyclic impact queries, temporal filters, indexing and concurrency before changing this decision.

A process boundary alone does not establish license compatibility or security isolation. Pin versions, inspect transitive dependencies and redistribution conditions before adoption. External engines are evaluated with synthetic data and a denied network; never persist raw detector JSON or logs. No detector installed by this commit. Betterleaks upstream documents optional active verification, account analysis and revocation: these capabilities must never be enabled by discovery adapters. Do not rely on defaults alone; sanitize environment, restrict rule/config selection, and deny egress at the worker boundary. Evaluate its published performance claims independently on our synthetic corpus.

## ADR-001: language

Rust is the sole first-party implementation language by owner decision. Cargo workspace, native CLI, scanners, core, storage, tests and desktop. The Rust regression suite covers the original safety behavior. Benchmarks optimize Rust implementation, not language selection. See ADR-007.

## ADR-002: extension and security boundary

Use versioned, explicit capability contracts. Built-in adapters first; optional out-of-process plugins later with allowlisted input, bounded resource use and OS-enforced isolation. Validate typed output and sanitize before persistence. Plugins must not write directly to the catalog. In-process plugins and untrusted executable configuration are not accepted in the MVP.

## ADR-003: storage

Embedded SQLite by default, native PostgreSQL alternative via shared storage port, separate migrations and conformance tests. PostgreSQL isolated from discovery; same-host Unix socket or explicitly configured private LAN/VPN/overlay (including Tailscale), with private TCP enabled only after confinement validation. Public/external connectivity and VPN administration are out of scope. No automatic cross-host sync. Relational edges and bounded recursive queries first; graph DB/event broker only after benchmarks. Catalog not on any workload's critical path.

## ADR-004: licensing

Apache-2.0 is a candidate, pending owner approval and pinned integration license analysis. Do not redistribute third-party binaries or libraries until reviewed. Rust toolchain and reviewed local dependencies are required for new development; no dependency fetch at runtime. Legacy Python is migration evidence only.

## ADR-005: provenance and identity

An asset, its version, a storage occurrence and an observation are distinct. A file name is a candidate, not proof of content. Equal values are not proof of shared identity or copying. No inferred consumer becomes confirmed just because its file was opened. See [contract](contract.md).

## Implementation gates

1. Synthetic filesystem inventory and strict graph contract.
2. Offline detection comparison, isolated adapters, safe scan coverage.
3. Catalog and lineage vertical slice with KeePass and certificates.
4. Continuous observation, temporal lineage and impact analysis.
5. Offline snapshot interoperability, local-only interfaces and hardened releases.

Benchmarks: fixed generated datasets with ground truth; capture missed assets, false positives, wall/CPU time, peak RSS, bytes visited, incomplete coverage and canary disclosure. No production claims before these measurements.
