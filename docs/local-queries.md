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

## Desktop component

The ds-desktop crate renders a native egui catalog, kind and ID filters, a 24-item page, profile evidence, related nodes, impact and an optional RFC3339 lineage filter. Each view holds one session. A traversal shows at most 64 other nodes and reports truncation. Changing the domain requires a new session and view. There is no HTML, webview, automatic URL handling, downloaded font, listener or window backend.

The standalone integration test renders and tessellates synthetic views in memory under Seccomp and checks for unexpected platform commands. This validates the widget only. No desktop executable, compositor connection, clipboard, accessibility bridge or packaged application is enabled. A native display backend requires a separate review of local IPC and input/output authorization. The scanner must never receive a display connection.
