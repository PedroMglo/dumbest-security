# Graph contract v1 (draft)

The closed-field JSON Schema is the transport contract for sanitized observations and graphs. It is not a proof that a string is free of sensitive data: source adapters must also use allowlisted metadata projection. Version the contract separately from the program. IDs are opaque and source/domain scoped; never derive public IDs from plain secret hashes. Cross-record integrity (unique IDs, references, allowed endpoint kinds and time ordering) must be enforced during ingest, in addition to JSON Schema validation.

- asset: logical object; unknown origins remain absent, not guessed.
- version: a version of that logical object, not its storage location.
- occurrence: an observed instance in a source/location, which may be historic.
- source: an authorized inventory source; paths may be sensitive.
- identity, resource, workload, activity: parties, targets, consumers and operations.
- observation: evidence from a particular scan run, separate from a relationship.
- relationship: typed assertion backed by observations, confidence and observed time. Multiple conflicting assertions may coexist. No secret values or raw evidence excerpts.
- scan_run: time and coverage; incomplete runs cannot prove absence.

Observed time is when evidence was collected. Valid time refers to an independently supported effective interval; omit it if unknown. Unknown does not mean inactive. Logical reuse is distinct from copy provenance and version succession. Use public certificate fingerprints only under the appropriate metadata policy.

PROV mapping: asset/version/occurrence/resource -> prov:Entity; activity/scan -> prov:Activity; identity/workload -> prov:Agent when acting; issued/generated/used/derived edges map only where evidence supports the respective PROV relation. CBOM mapping: public certificates and keys can map to cryptographic assets and supported dependency relationships; identity, uncertainty and provenance extensions may not round trip. No secret values or sensitive local paths in default exports.

## Migration

v1 is an unreleased draft. Breaking changes require a new schema version, explicit forward migration with synthetic fixtures and preservation of original evidence; never silently reinterpret past observations. Unknown versions fail closed. Additive fields need a schema revision and consumer capability negotiation. The experimental SQLite catalog uses the graph-v1 snapshot schema. Future changes require explicit migration tests under #7.

The golden fixture intentionally includes two independent credentials with reused value evidence, a copied occurrence, rotation, certificate chain and inferred consumer. It contains no actual credentials or cryptographic material.

## Rust graph integrity rules (draft)

The Rust decoder accepts at most 8 MiB per transport or programmatically constructed graph, 20,000 nodes, 50,000 runs, observations and relationships each, and 64 evidence references per relationship. It requires named objects for the envelope and each record, and rejects undeclared fields and explicit null optionals. The Draft 2020-12 schema also declares the collection limits, 64-character date-time limit, unsigned 64-bit ordinal range and completion date requirement for complete runs. Offline conformance tests check these shapes and replay representative graphs from native producers. Tests of additional producer outputs and schemas remain part of release validation.

A graph is bound to one explicitly selected security domain. Versions inherit the asset domain and occurrences inherit the source domain. Every reference must exist and be typed. IDs are unique across record collections. Version ordinals are unique within each logical asset. Rust checks scan and evidence chronology, half-open validity intervals and time formats, including leap-second placement in UTC. Snapshot collections and evidence ID lists are canonically ordered by opaque IDs. Input array order carries no evidence.

Endpoint conventions: version-of points from version to its actual asset, occurrence-of from occurrence to its actual version, stored-in from occurrence to its actual source; copied-from connects occurrences and cannot assert a different known version; rotated-to connects increasing ordinals of the same asset. Consumption connects an asset/version/occurrence to a workload; access connects occurrence to workload; signed-by connects logical assets or versions. References and depends-on are dependency-directed; reuse links versions without merging identities. The implementation documents other allowed endpoint combinations. Evidence must relate to one endpoint and must not be observed after the assertion. Catalog-mode confirmed assertions are currently limited to metadata-backed structural assertions or runtime-access-backed access assertions. Other claims require appropriate declared/inferred/unknown status until more specific evidence methods exist. Synthetic fixtures may use synthetic_test only in synthetic mode. These constraints do not verify source authenticity or guarantee no sensitive strings entered an identifier.

Queries: neighborhood traverses asserted directions or both directions, including separately labeled structural associations in the nonhistorical view. As-of filters assertion observation time and explicit validity intervals; nodes and implicit structure have no timestamps in v1, so it omits implicit structure and does not reconstruct full historical snapshots. Impact traverses dependency-to-dependent, including structural asset/version/occurrence associations, reverse dependencies/references/signatures and consumer links. Access is potential impact only; equality, copying and rotation alone are not causal dependencies. It considers all recorded evidence, including historic claims, and is not a guaranteed current state. Confirmed path is a statement about evidence/structure, not downtime. Bounded traversal marks truncation and incomplete scan coverage; absence is never proof of safety.

When an asset/version or version/occurrence association has an explicit membership assertion, traversal uses that assertion's confidence and times for the association. Impact traverses these assertions from parent to member. Time filtering excludes unavailable assertions without substituting an undated connection. The [local identity view](catalog.md#query-the-lineage-of-a-declared-asset) uses this rule for user-declared memberships.

The [synthetic reuse worker](credential-reuse.md) exercises the existing `REUSES_VALUE_OF` relation with exact comparisons from one supplied frame or two explicitly selected local captures. In paired mode each capture retains its own observations, and a separate comparison observation supplies the evidence time for cross-capture relationships. Equality evidence connects declared versions, preserving each asset identity and leaving validity intervals unknown. Synthetic observations remain scoped to synthetic-mode queries.

The [synthetic OpenPGP inventory](openpgp.md#verify-synthetic-subkey-bindings) uses `SIGNED_BY` for a verified subkey-binding signature. The edge points from the subkey version to the primary version and records the worker's observation time. Verified bindings in a portable snapshot carry report-local positions and the producer's verification result. Trust, origin and revocation require separate evidence.
