# Local read-only queries

The CLI binds a ds-sdk session to a validated snapshot, an existing offline guard, an independently selected security domain and an evidence mode. A session borrows one graph. It accepts no data source, path, command, connection string or executable code. The invoking application authorizes access before binding. Possession of a domain name is insufficient for user authentication. Treat identifiers and every response as sensitive.

Version 1 responses contain schema_version, synthetic and result. The SDK offers catalog filters and an exclusive ID cursor, scan coverage, lineage, impact, review and change assessments. Catalog pages include evidence for the selected IDs and run coverage for the whole authorized snapshot. IDs use the graph identifier grammar. The CLI limits catalog results to 100. An invalid query fails with a fixed error.

```sh
target/debug/dumbest-security demo find asset.
target/debug/dumbest-security demo plan asset.a rotate
target/debug/dumbest-security demo plan v.ca revoke-certificate
target/debug/dumbest-security demo plan v.leaf replace-certificate
```

For a saved scan use `plan DB_DIR KEY_DIR DOMAIN RUN occ.00000 remove-file` to **review** an occurrence. No file operation is requested or performed. Rotation accepts credential assets and versions. Replacement and revocation require certificate assets or versions. Scanned filenames carry no such identity.

The plan walks dependencies in both directions. Each traversal has independent depth, node and edge budgets. It lists paths with structural or confirmed support separately from possible exposure, indexes supporting assertions by ID and identifies cycles in the visited downstream subgraph. Historical assertions count. A missing cycle or consumer is inconclusive. The checklist calls for resolving coverage gaps, inspecting cycles, verifying ownership and recovery. It grants no approval and has no execution mode.

## Snapshot overview

Run `demo overview`, `overview DB_DIR KEY_DIR DOMAIN RUN` or `from-snapshot overview`. Each returns counts of graph nodes by kind, occurrences without a version, assertions by confidence, observations, scan completeness and filename profile matches. The session computes the summary once per immutable graph. It includes all recorded assertions, including historical ones. Filename counts reflect observations. Unrecognized rule identifiers contribute to a single other count. No user-provided identifiers, labels or timestamps appear. Counts remain sensitive.

The snapshot graph contains no list of unclassified files. For the number of unmatched visits and skip reasons use `coverage DB_DIR KEY_DIR DOMAIN RUN`. A complete metadata scan cannot establish that all assets were discovered.

## Comparing recorded assertions

`demo timeline asset.a 2025-12-31T00:00:00Z 2026-01-02T00:00:00Z` compares the two instants for the selected item, its versions and their occurrences. For stored runs use `timeline DB_DIR KEY_DIR DOMAIN RUN NODE START END`. The start must precede the end. The optional `--known-at RFC3339` defaults to the end and excludes assertions observed later. A later cutoff lets the reader inspect backdated evidence. Missing effective starts use observation time. An exclusive end at or before that fallback yields no projected interval.

The result reports assertions present at both instants, beginning, ending or transient between them. The first 100 are ordered by effective start and ID, with total and truncation. An assertion can be learned after the first instant even if it was effective earlier. Structural membership uses the supplied snapshot. This query cannot reconstruct missing scans or node lifetimes.

## Repeated queries

Each SDK session lazily prepares sorted adjacency for bidirectional lineage and impact separately. It holds these indexes until the session is dropped. It cannot change graphs or domains. Dated and single-direction lineage always rebuild the appropriate edges. No responses or root-specific approvals are cached. The memory tradeoff matters for large graphs. The [synthetic benchmark](validation.md) compares fresh and reused sessions with different query roots.

## Desktop component

The ds-desktop crate renders a native egui catalog, kind and ID filters, a 24-item page, profile evidence, related nodes, impact and an optional RFC3339 lineage filter. The Overview tab shows aggregate counts and confidence bars. Select a category to filter the catalog or select it again to clear the filter. Selecting a catalog item opens lineage. The Review tab evaluates the [local policy](reference-governance.md) at a supplied RFC3339 time. Selecting a subject or related item opens lineage. Editing the time clears stale results. Each view holds one session. A traversal shows at most 64 other nodes and reports truncation. Changing the domain requires a new session and view. There is no HTML, webview, automatic URL handling, downloaded font, listener or window backend.

The standalone integration test renders and tessellates synthetic views in memory under Seccomp and checks for unexpected platform commands. This validates the widget only. No desktop executable, compositor connection, clipboard, accessibility bridge or packaged application is enabled. A native display backend requires a separate review of local IPC and input/output authorization. The scanner must never receive a display connection.

## Time-qualified potential impact

```sh
target/debug/dumbest-security demo impact asset.a --as-of 2026-01-01T00:00:00Z
target/debug/dumbest-security demo impact-diff asset.a 2025-12-31T23:59:59Z 2026-01-01T00:00:00Z
```

The example gains an inferred path to workload.demo. Add `--known-at 2025-12-31T23:59:59Z` to exclude that later evidence. Both commands also work through from-snapshot and with DB_DIR KEY_DIR DOMAIN RUN before the node ID. The SDK exposes impact_at and impact_diff. Bare impact still considers all recorded evidence.

Both endpoints use the same observation cutoff, defaulting to the end of the interval. Validity includes the start and excludes the end. A missing start defaults to the observation. Structural links are undated snapshot context throughout. This comparison cannot reconstruct historical node populations or detect a dependency that appeared and disappeared between endpoints. Use timeline for transient assertions.

Gained and lost refer to graph reachability only. Changed means a different minimum distance or confirmed path flag. Inspect before and after links for evidence changes. If either search exceeds a limit the three lists are suppressed and traversal_complete is false. Coverage can remain partial even when traversal finishes.

### Desktop comparison

Select a catalog item and open Timeline. Enter Start and End as RFC3339 timestamps and optionally set Known at. Compare displays changes in potential impact and up to 100 assertions, with confidence, validity and observation times. Use a related item button to change the selection. Editing the interval or switching items clears the previous result. The widget caps each search at five hops, 65 nodes and 512 steps. A limit warning replaces the change counts when either traversal is truncated. Tests render five views at 580 and 960 pixels wide without a window or external platform commands. A native window backend, keyboard and accessibility review still require separate work.
