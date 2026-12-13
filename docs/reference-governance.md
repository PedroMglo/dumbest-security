# Reference resolution, lifecycle and governance (Rust draft)

## Static reference resolution

The pure resolver in ds-lineage accepts adapter-assigned opaque reference keys, reference kind, explicit scope and validated graph endpoints/evidence. It does not interpret real environment variables, paths or values. Same key in another scope or kind does not match. Duplicate bindings to the same target are deduplicated; multiple distinct targets are ambiguous and no edge is selected. Missing bindings remain unresolved. A unique match proposes an INFERRED REFERENCES edge with request and binding observation IDs. The caller must assign the assertion time, preserve evidence and revalidate the graph before ingesting it. No actual usage or authentication is inferred from static references. Evidence must relate to the consumer/target; domain integrity is inherited from the validated graph. Static format parsers are still pending.

## Lifecycle

The pure Rust lifecycle evaluator takes an explicit RFC3339 evaluation time and a configurable warning horizon. It distinguishes absent/partial validity, before recorded start, within recorded window, approaching recorded end and recorded end passed. It does not establish active status, successful use, revocation or actual rotation. No ambient clock or remote verification. Certificate validity is assessed only from recorded version intervals; these fields are not yet populated from certificate parsers.

## Governance

The initial deterministic policy version builtin.v1 emits bounded review findings for incomplete scan coverage, occurrences without a linked version, credential reuse assertions (with recorded confidence and relationship ID), and certificate validity unknown/approaching/past recorded end. There is no forced periodic password rotation. Reuse assertions observed after evaluation time or outside explicit validity are excluded; the other checks evaluate the supplied graph snapshot, not a reconstructed historical graph. Findings preserve stable rule names, opaque subject/relationship IDs, policy version, evaluation time, synthetic mode and incomplete coverage. A review is not an audit or proof of safety. No severity inflation, automatic alerts, deletion, rotation, or remediation actions. Persistence, owner annotations, suppression, notifications and broader rules remain later work.

All algorithms and tests are Rust, pure and local. No new external dependency or network client added by this increment. Inputs may still contain sensitive metadata; shape validation is not sanitization. Synthetic-only development; compile and run offline locally before any merge.

## Identity and reference previews

`demo identity occ.copy` returns the recorded source, asset, version, ordinal and up to 100 other occurrences of that same version. A metadata scan has unknown versions. The SDK returns an empty peer list and requires identity review in this case. It never groups missing IDs, reused values or similar paths into one identity.

The Rust `references::preview` function takes a selected batch of requests and the supplied bindings. It recomputes proposed endpoints from scoped evidence, marks each edge inferred, preserves observation IDs and validates the whole graph with the original domain and evidence mode. An unresolved, ambiguous, truncated, duplicate or backdated claim rejects the batch. The caller retains the original graph. Preview neither persists changes nor authenticates an assertion. Consumers must ensure the binding set is complete for the selected scope.
