# Encrypted local history

The experimental persistent format is version 4. Encrypted versions 2 and 3 of the catalog open read-only. Use the existing copy command to create and verify a new version 4 catalog before appending scans, reviews or identity declarations. Migration is transactional on the destination. The source remains untouched. New writes require SQLCipher 4, a local 0700 catalog directory and a separate local 0700 key directory. Use a protected, nonsynchronized volume. The README demo uses separate temporary directories in the checkout for synthetic tests only. Use separate protection for the key in any future deployment. The CLI rejects saved scan roots that overlap either directory by normalized path. Keep both directories outside all scan scopes, including aliases and bind mounts. Never publish either directory.

Run `init-key KEY_DIR` once for a fresh empty directory. This uses the OS random source to create a 32-byte owner-only key file exclusively. A wrong or missing key refuses access. Key bytes never appear in arguments. The application clears its Rust key buffer and raw-key statement on drop. This does not guarantee erasure of native library or OS buffers. Never enable SQL tracing. Losing the key loses the catalog. There is no plaintext fallback or in-place conversion of the earlier unsupported plaintext preview. Retain the older synthetic fixture for a new scan.

- `scan --summary --save DB KEYS DOMAIN RUN TARGET...` atomically stores a graph, coverage summary and location index. Every new scan needs its own opaque run ID.
- `history DB KEYS DOMAIN [AFTER_SEQUENCE]` lists at most 100 records in commit order. `coverage DB KEYS DOMAIN RUN` reads one typed summary.
- `trace DB KEYS DOMAIN RUN OCCURRENCE [AFTER_SEQUENCE]` follows one exact location across up to 100 same-scope runs per page. The occurrence ID can change after sorting. A missing occurrence is reported as null. Size and profile comparisons are withheld for different registry versions.
- `diff DB KEYS DOMAIN FIRST SECOND` compares only runs with equivalent normalized root sets, recursion and profile version. HMAC-SHA-256 tags use a per-catalog random key inside the encrypted database and separate scope and location labels. They never enter reports. The operation matches exact path bytes. A moved file can appear on both sides as separate locations. A change in size or profile does not establish a version change. One-sided observations never imply deletion. Missing scope and partial traversal cannot prove absence.
- `verify DB KEYS DOMAIN` runs SQLCipher page authentication, SQLite integrity and foreign-key checks and revalidates snapshots.
- `copy DB KEYS DOMAIN NEW_DB NEW_KEYS` makes an explicitly requested local encrypted backup or restore. Initialize the destination key separately for rotation. Use an empty, private destination and quiesce writers. The command refuses existing files, reopens and verifies the copy and leaves the source intact. Keep the previous copy until independent restore verification. Preserve failed or interrupted destinations for review. Do not remove journals by hand.

No keyring or hardware binding, trusted freshness counter, automatic key rotation or remote transfer is provided. A compromised account can access its files. The isolated test cases cover wrong keys, tampering, directory and file restrictions, copy, restore, conflict and coverage. Power-loss tests on the intended filesystem remain necessary.

## Location reviews and corrections

Review annotations stay in the encrypted catalog and its encrypted backups. They never enter a PostgreSQL projection. Use opaque numeric IDs only. An owner is a local reference, never a username, password, URL or free-text note. The owner ID 0 means unknown. A review concerns the same path under the same normalized scan scope. It establishes no secret or file identity.

Using the README example, declare a test owner and inspect the resulting page.

```sh
target/debug/dumbest-security annotate "$catalog_dir" "$key_dir" domain.lab run1 occ.00000 1 0 42 test reviewed 2026-01-02T00:00:00Z
target/debug/dumbest-security events "$catalog_dir" "$key_dir" domain.lab
target/debug/dumbest-security reviews "$catalog_dir" "$key_dir" domain.lab run1 2026-02-01T00:00:00Z --owner 42 --through 1
```

- After the occurrence, supply a unique positive event number, previous event number (0 for the first), owner number, purpose (unknown, service, test, personal or backup), state (pending, investigate or reviewed) and effective timestamp in RFC3339. IDs fit unsigned 32-bit integers. Timestamps must fit nonnegative signed 64-bit Unix nanoseconds.
- A correction is another event referencing the **latest committed** event at that location. A stale predecessor or conflicting reuse of an ID is rejected. Replaying a matching event returns its original sequence. The event journal retains the anchor run, effective time and record time independently. Commit order controls replay even if the system clock changes.
- The query time applies to declarations on a selected snapshot. It does not reconstruct historical filesystem state. At a given sequence watermark the last committed declaration already effective at the supplied time wins. A backdated correction can change earlier effective history. Use the original watermark to reproduce the earlier view. Use the returned through and next_after values as --through and --after for stable pagination. Events pages take an exclusive sequence cursor.
- A carried declaration, unknown owner, changed size or profile, partial source coverage or unresolved state requires review. This remains true even if a different snapshot was marked reviewed. Missing paths never create deletion events. The annotation journal is append-only through the application. SQLite triggers guard updates and deletes. Integrity and foreign key checks cannot prevent replacement of the entire catalog with an older valid copy.
- Retention is manual. No expiry, purge, automatic pruning or destructive action is implemented. Keep encrypted copies and their keys under the same access and retention controls. No in-place legacy plaintext upgrade is supported.

## Reconcile recorded locations

Use `reconcile DB KEYS DOMAIN FIRST SECOND` with two immutable runs in increasing commit order. The domain, normalized scope, recursion setting and registry version must match. Both graphs and their location indexes are checked in the same SQLite read transaction. No data is updated or removed. Each result references opaque occurrence IDs within the corresponding run and allowlisted profile labels. No path, byte length or comparison tag is returned.

| Status | Meaning |
| --- | --- |
| metadata_equal | Size and routing profile agreed at the same path. File identity and contents remain unknown. |
| metadata_changed | Size or routing profile differed at the same path. |
| only_in_first, only_in_second | The other scan completed its requested coverage and had no candidate at that path. |
| unknown_in_first, unknown_in_second | The scan missing that observation had a coverage gap. |

Filter with `--profile ID` (either side) and `--status STATUS`. Up to 100 matches are returned per page. Pass the numeric `next_after` value to `--after` with the same runs and filters. A rename can produce two one-sided observations. Never infer creation, deletion or rotation from this view.

The `reviews` command also accepts `--profile ID`, `--purpose unknown|service|personal|test|backup` and `--requires-review true|false`. A previously reviewed location can still require attention after a rescan. All filters apply before pagination.

## Declared asset and version membership

Use synthetic numeric identifiers within a single local catalog. For example, after saving two scans with one registered candidate each, run the following commands with the same DB, KEYS and domain as the scans.

```text
assign DB KEYS lab r1 occ.00000 1 0 7 5 2026-03-01T00:00:00Z
assign DB KEYS lab r2 occ.00000 2 0 7 5 2026-03-02T00:00:00Z
members DB KEYS lab 7 2026-03-03T00:00:00Z
assign DB KEYS lab r2 occ.00000 3 2 0 0 2026-03-02T00:00:00Z
members DB KEYS lab 7 2026-03-03T00:00:00Z --through 2
identity-events DB KEYS lab --after 0
```

After the occurrence, supply a unique positive u32 event ID, the preceding event for that run and occurrence (zero initially), asset ID, asset-local version ID and effective time. Two zeros withdraw an existing declaration. Exact retries return the original sequence. Conflicting or stale writes fail. The latest committed declaration effective by the requested instant wins, including backdated corrections. Pin the returned through sequence on subsequent pages and use next_after as the cursor. Each page contains at most 100 records. Journal timestamps use Unix nanoseconds.

Membership is explicit and applies only to the named occurrence. A rescan or a rename needs fresh evidence. Unmatched files have no addressable occurrence. The immutable snapshot, its identity query and its impact graph retain their original evidence. No declaration implies verified equality, permission to rotate, or absence elsewhere.
