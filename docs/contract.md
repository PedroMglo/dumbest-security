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

v1 is an unreleased draft. Breaking changes require a new schema version, explicit forward migration with synthetic fixtures and preservation of original evidence; never silently reinterpret past observations. Unknown versions fail closed. Additive fields need a schema revision and consumer capability negotiation. No storage migration yet; #7 owns persistence.

The golden fixture intentionally includes two independent credentials with reused value evidence, a copied occurrence, rotation, certificate chain and inferred consumer. It contains no actual credentials or cryptographic material.
