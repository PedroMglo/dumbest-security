# Synthetic credential reuse evidence

`synthetic-credential-reuse` compares credential specimens supplied in one anonymous pipe. `synthetic-credential-reuse-file` reads the same frame from one explicitly selected regular local file. Both use a sealed offline worker and accept synthetic fixtures only. The first line is a versioned JSON object. The first byte after the newline starts the concatenated specimen bytes in declaration order.

```sh
set -o pipefail
printf '%s\n%s' \
  '{"schema_version":1,"specimens":[{"scope":1,"asset":1,"ordinal":1,"kind":"password","size":9},{"scope":1,"asset":2,"ordinal":1,"kind":"password","size":9}]}' \
  'fixture-afixture-a' |
  dumbest-security synthetic-credential-reuse 2026-03-01T00:00:00Z matches
```

The header accepts at most 8 KiB and one to 64 named specimen records. Each record declares a positive 16-bit `scope`, `asset`, `ordinal` and `size`, plus a `kind` of `password` or `token`. The payload has 1 to 512 bytes per specimen. Duplicate versions, conflicting kinds within one asset, unknown fields, unsupported versions and mismatched lengths cause refusal of the entire frame. An asset number is local to its declared scope. The scope declaration groups specimens supplied by the caller and carries no authorization claim.

Matching requires byte equality, equal original lengths and the same scope and kind. The worker compares fixed-width buffers using `subtle` and clears its owned input and comparison buffers using `zeroize` before producing the graph. The buffers use fixed allocations. The worker creates no correlation key or fingerprint. Process-memory controls and buffer clearing have separate guarantees, and transient copies in I/O buffers or the operating system remain outside the clearing step. [Constant-time equality API](https://docs.rs/subtle/2.6.1/subtle/trait.ConstantTimeEq.html), [zeroize memory guarantees](https://docs.rs/zeroize/latest/zeroize/#stackheap-zeroing-notes).

`matches` returns `REUSES_VALUE_OF` edges between distinct, caller-declared versions whose supplied specimens matched. The direction is from the later fixture position to the earlier one. This direction records ordering in the frame and carries no historical or causal meaning. `catalog`, `overview` and `lineage` accept the same frame. The graph preserves the declared asset and version structure, gives each scope its own source and scan run, records partial coverage and uses batch-local identifiers. A match adds evidence for both specimens and the exact comparison. `impact` keeps its existing rules for causal dependencies, so a reuse edge alone cannot propagate impact to another asset.

## Reopen redacted evidence

Select `snapshot` to export the observations for later local queries. The snapshot contains the observation time and at most 64 slots with batch-local scope and asset numbers, version ordinal, kind and first equal slot position. It stays within 8 KiB even when all 64 specimens match. The snapshot reader checks the numbering, version uniqueness and kind and scope of each representative before constructing a graph. A snapshot carries equality claims from its producer and uses synthetic validation mode.

```sh
set -o pipefail
dumbest-security synthetic-credential-reuse-file 2026-03-01T00:00:00Z synthetic-frame snapshot |
  dumbest-security from-credential-reuse-snapshot lineage version.00
```

The native viewer accepts the same snapshot with `--reuse-snapshot` on an anonymous pipe. A snapshot contains equality metadata and should remain in the authorized local environment.

The [encrypted catalog](catalog.md#store-synthetic-credential-reuse-reports) and [isolated PostgreSQL test adapter](postgres.md#synthetic-credential-reuse-reports) can store and reopen the snapshot. Each saved run keeps its own observation positions and equality groups. The report can be queried again after the comparison worker exits.

## Compare two synthetic captures

`synthetic-credential-reuse-between` accepts two explicitly selected, distinct local files in the original framed format. Use captures from independent synthetic runs and declare their observation times and the comparison time. The earlier capture time must precede the later capture time. The comparison time must be at or after both capture times. Times are compared as instants, including timezone offsets. The command accepts up to 64 specimens in total. Both files are pinned and checked individually, and both input descriptors close before parsing begins.

```sh
set -o pipefail
dumbest-security synthetic-credential-reuse-between \
  2026-03-01T00:00:00Z synthetic-earlier-frame \
  2026-03-02T00:00:00Z synthetic-later-frame \
  2026-03-03T00:00:00Z snapshot |
  dumbest-security from-credential-reuse-snapshot matches
```

Use the same declared scope number for both captures only when they belong to the same authorized scope. Equality requires the same scope, credential kind, length and bytes. Asset numbers are local to each capture. Even identical asset and version numbers on both sides create distinct graph nodes. The version 2 snapshot reports groups with matches across the captures. Positions belonging to a single capture's unmatched groups appear as singletons. The snapshot adds the two declared capture times and the position of the first later specimen. It retains the 8 KiB bound and works with the same catalog and viewer commands as version 1.

A reuse edge points from a later-capture version to an earlier-capture version. It refers to both specimen observations and the comparison observation. The edge becomes visible in historical queries at the comparison time, with an unknown validity interval. This is evidence about the supplied bytes. The capture times and scope come from the caller. The comparison provides no independent authentication of a capture, stored scan, production credential or asset identity. A prior redacted report can be reopened for queries. A fresh comparison requires both explicitly supplied synthetic inputs.

## Compare credential literals from recorded occurrences

Use the same encrypted catalog for two synthetic captures made with `scan --record-move-evidence --save`. Select up to 64 distinct files in total and give each its original capture, occurrence ID, expected credential kind and current local path. Keep both sets of files available at their recorded versions.

```sh
set -o pipefail
dumbest-security compare-occurrence-credentials DB KEYS domain.synthetic EARLIER_SCAN LATER_SCAN COMPARED_AT \
  --snapshot -- occ.00000 password ./earlier.json -- occ.00003 password ./later.env |
  dumbest-security from-credential-reuse-snapshot matches
```

The catalog verifies the recorded location and file version in one read-only transaction. Only then can the worker read the pinned files, with an 8 KiB limit per file. The worker accepts one literal of the requested kind from a top-level UTF-8 JSON string field or a line-oriented UTF-8 assignment. It recognizes names such as `password`, `DB_PASSWORD`, `token` and `ACCESS_TOKEN` and checks for ambiguity in the chosen kind. The JSON subset uses unescaped strings. The assignment subset supports plain or simply quoted values. An ambiguous, missing, empty, reference-shaped or over-limit specimen refuses the selection. The comparison uses the exact literal bytes, including spaces inside quotes, with a 512-byte limit per value.

Matching works across the supported file syntaxes and requires the same credential kind. The worker returns only report-local equality groups and clears its owned input and comparison buffers. The version 3 snapshot records the capture times and the numeric capture and occurrence positions from SQLCipher. As with other versions, an imported snapshot carries equality claims from its producer. Read `recorded_matches` for the occurrence pairs, or pipe the snapshot into `dumbest-security-desktop --reuse-snapshot` for a native view.

For the `token` kind, the worker also accepts one unambiguous literal `_authToken` from a registry-scoped [npm configuration](file-profiles.md#detect-npm-registry-credentials). It compares the literal with a token from any supported syntax. Multiple token declarations, variable references and unsupported quoting or escapes leave the selection without a usable specimen.

The same comparison accepts a single password or token from a complete [Java-style properties file](file-profiles.md#find-credential-fields-in-java-style-properties), including an extensionless file. JSSE `keyStorePassword` and `trustStorePassword` both count as password fields. The worker applies the properties grammar before comparing decoded UTF-8 bytes. Unicode escapes and continuations can represent the same literal as JSON or assignment text. Spaces in the decoded value participate in equality. A second field of the requested kind, a reference, an unclassified expression or a decoded control character refuses the selection. Valid TOML and YAML keep their own format classification.

Use `put-reuse` and `get-reuse` to replay the same report. In the source SQLCipher catalog or a verified copy, [`reuse-review --recorded`](catalog.md#resolve-every-recorded-occurrence) resolves all selected occurrences at their capture times. Explicit `--bind` review also remains available for individually selected events. The optional PostgreSQL broker can build the recorded review after [binding the report to both portable scans](postgres.md#review-reuse-from-two-bound-scan-captures).

Use [`--with-references`](catalog.md#trace-declared-workloads-for-equal-occurrences) with the recorded review to inspect the effective workload declarations for each occurrence in a matching pair.
