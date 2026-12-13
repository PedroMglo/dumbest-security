# Reference resolution, lifecycle and governance (Rust draft)

## Static reference resolution

The pure resolver in ds-lineage accepts adapter-assigned opaque reference keys, reference kind, explicit scope and validated graph endpoints/evidence. It does not interpret real environment variables, paths or values. Same key in another scope or kind does not match. Duplicate bindings to the same target are deduplicated; multiple distinct targets are ambiguous and no edge is selected. Missing bindings remain unresolved. A unique match proposes an INFERRED REFERENCES edge with request and binding observation IDs. The caller must assign the assertion time, preserve evidence and revalidate the graph before ingesting it. No actual usage or authentication is inferred from static references. Evidence must relate to the consumer/target; domain integrity is inherited from the validated graph. Static format parsers are still pending.

## Lifecycle

The pure Rust lifecycle evaluator takes an explicit RFC3339 evaluation time and a configurable warning horizon. It distinguishes absent/partial validity, before recorded start, within recorded window, approaching recorded end and recorded end passed. It does not establish active status, successful use, revocation or actual rotation. No ambient clock or remote verification. Certificate validity is assessed only from recorded version intervals; the [synthetic public certificate projection](pki.md) supplies these fields only in the sealed test process.

## Governance

Policy `builtin.v2` reports incomplete coverage, unlinked occurrences, reuse assertions, certificate validity gaps and recorded expiry. A logical asset needs a direct declared or confirmed MANAGED_BY assertion. A location review and an inferred manager cannot satisfy that rule. A rotation can yield a review of a recorded occurrence and a review of a recorded consumer of the earlier version. Each gives the first matching example in canonical ID order. A reference, a consumer of the later version or an asset-level link cannot establish consumption of an earlier version.

The explicit evaluation time limits observations and relationship claims. Effective intervals include the start and exclude the end. Coverage, certificate windows and structural membership come from the supplied snapshot. They cannot establish historical presence or current use. Findings preserve separate confidence, evidence IDs and relationship IDs for rotation and consumption. Up to 16 subject observations give context with an explicit truncation flag. These observations cannot prove absence. The default result retains 1,000 findings and reports the total. Findings do not establish active status, force rotation or trigger remediation. [Local review annotations](catalog.md) remain separate. Suppression, notifications and broader rules remain open.

## Identity and reference previews

`demo identity occ.copy` returns the recorded source, asset, version, ordinal and up to 100 other occurrences of that same version. A metadata scan has unknown versions. The SDK returns an empty peer list and requires identity review in this case. It never groups missing IDs, reused values or similar paths into one identity.

The Rust `references::preview` function takes a selected batch of requests and the supplied bindings. It recomputes proposed endpoints from scoped evidence, marks each edge inferred, preserves observation IDs and validates the whole graph with the original domain and evidence mode. An unresolved, ambiguous, truncated, duplicate or backdated claim rejects the batch. The caller retains the original graph. Preview neither persists changes nor authenticates an assertion. Consumers must ensure the binding set is complete for the selected scope.
