# Encrypted local history

New experimental catalogs use format version 53. Encrypted formats 2 and 3 open read-only. Format 4 supports scans, reviews and identity declarations. Format 5 adds [portable workload references](#store-portable-workload-references), format 6 adds [synthetic format reports](#store-synthetic-format-reports), format 7 adds [synthetic credential reuse reports](#store-synthetic-credential-reuse-reports), format 8 adds [synthetic OpenPGP inventories](#store-synthetic-openpgp-inventories), format 9 adds [synthetic SSH inventories](#store-synthetic-ssh-inventories), format 10 adds [synthetic X.509 reports](#store-synthetic-x509-reports), format 11 adds [synthetic KeePass inventories](#store-synthetic-keepass-inventories), format 12 adds [synthetic KeePass comparisons](#store-synthetic-keepass-comparisons), format 13 adds [optional observations for possible moves](#review-possible-file-moves), format 14 adds [identity declarations backed by a reviewed move](#declare-membership-after-reviewing-a-move), format 15 adds [sequenced workload attachments for identity views](#include-declared-workload-references), format 16 adds [synthetic Kubernetes reports](#store-synthetic-kubernetes-reference-reports), format 17 adds [synthetic Kubernetes comparisons](#store-synthetic-kubernetes-comparisons), format 18 adds [synthetic format comparisons](#store-synthetic-format-comparisons), format 19 adds [identity format evidence declarations](#attach-format-evidence-to-an-identity-event), format 20 adds [saved identity comparisons](#save-and-reopen-a-synthetic-identity-comparison), format 21 adds [paired X.509 reports](#store-synthetic-x509-comparisons), format 22 adds [workload references to format captures](#attach-workload-references-to-a-format-capture), format 23 adds [protected file modification observations](#follow-a-recorded-file-object), format 24 adds [saved systemd reference comparisons](#save-and-reopen-a-systemd-reference-comparison), format 25 adds [saved Compose reference comparisons](#save-and-reopen-a-compose-reference-comparison), format 26 adds [format evidence bound to a checked file version](#observe-format-evidence-at-a-recorded-occurrence), format 27 adds [verified evidence before identity assignment](#observe-format-before-declaring-an-identity), format 28 adds [verified headers for large occurrences](#observe-headers-in-larger-files), format 29 adds [saved reuse reviews](#store-a-completed-reuse-review), format 30 adds [saved OpenPGP workload comparisons](#store-openpgp-workload-comparisons), format 31 adds [saved move reviews](#archive-a-possible-move-review), format 32 adds [saved capture impact comparisons](#archive-a-capture-impact-comparison), format 33 adds [saved KeePass workload comparisons](#store-keepass-workload-comparisons), format 34 adds [archived pip TLS workload comparisons](#store-pip-tls-workload-comparisons), format 35 adds [archived Java TLS workload comparisons](#store-java-tls-workload-comparisons), format 36 adds [archived capture lineage comparisons](#archive-a-capture-lineage-comparison), format 37 adds [archived AWS profile comparisons](#archive-an-aws-profile-comparison), format 38 adds [archived GnuPG keyring comparisons](#archive-a-gnupg-keyring-comparison), format 39 adds [archived GnuPG ownertrust reviews](#archive-gnupg-ownertrust-from-a-recorded-capture), format 40 adds [archived GnuPG ownertrust comparisons](#archive-a-recorded-gnupg-ownertrust-comparison), format 41 adds [archived Gradle workload comparisons](#store-gradle-workload-comparisons), format 42 adds [archived Cargo registry workload comparisons](#archive-a-cargo-registry-workload-comparison), format 43 adds [archived libpq client certificate comparisons](pki.md#archive-and-reopen-a-libpq-client-certificate-comparison), format 44 binds [partition capture plans](#capture-a-partition-plan-as-a-batch), format 45 adds [archived Apache server certificate comparisons](pki.md#archive-and-reopen-an-apache-server-certificate-comparison), format 46 adds [archived certificate request comparisons](pki.md#archive-and-reopen-a-certificate-request-comparison), format 47 adds [archived NGINX certificate comparisons](pki.md#archive-and-reopen-an-nginx-certificate-comparison), format 48 adds [extended recorded Terraform reads](#observe-larger-terraform-state-files), format 49 adds [local Kubernetes capture bindings](#bind-saved-kubernetes-reports-to-local-captures), format 50 adds [archived NetworkManager comparisons](#archive-a-networkmanager-comparison), format 51 stores file-version tracking reasons, format 52 records verified hard-link groups in [saved occurrence pages](#list-the-saved-occurrences-behind-a-partitions-readiness-counts), and format 53 supports [encrypted metadata plan archives](#keep-a-metadata-plan-in-the-encrypted-catalog). Use `copy` to create and verify a format 53 destination from an older catalog. Migration is transactional on the encrypted destination and preserves the source. Writes require SQLCipher 4, a local 0700 catalog directory and a separate local 0700 key directory. Use a protected, nonsynchronized volume. The README demo uses separate temporary directories in the checkout for synthetic tests only. Use separate protection for the key in any future deployment. The CLI rejects saved scan roots that overlap either directory by normalized path. Keep both directories outside all scan scopes, including aliases and bind mounts. Never publish either directory.

Run `init-key KEY_DIR` once for a fresh empty directory. This uses the OS random source to create a 32-byte owner-only key file exclusively. A wrong or missing key refuses access. Key bytes never appear in arguments. The application clears its Rust key buffer and raw-key statement on drop. This does not guarantee erasure of native library or OS buffers. Never enable SQL tracing. Losing the key loses the catalog. There is no plaintext fallback or in-place conversion of the earlier unsupported plaintext preview. Retain the older synthetic fixture for a new scan.

Run `init-key --check KEY_DIR` to validate the directory and apply the same key creation confinement without creating or opening a key. On success it reports that the directory was empty and confinement was active. A refusal reports a fixed reason such as `untrusted_ancestor_owner`, `invalid_directory_mode`, `mount_scope_not_admitted` or `key_directory_not_empty`. The output omits paths, ownership values and directory entries. The check observes the current scope and leaves actual key creation and synchronization to `init-key`.

Run `doctor --catalog DB KEYS DOMAIN` to diagnose an existing catalog from the intended execution environment. It applies the normal read-only catalog confinement and runs the same integrity checks as `verify`. A refusal identifies the startup, catalog directory, key directory, isolation, database opening or verification stage with a fixed reason. Directory failures report the private-directory policy reason. A verification failure reports the phase, such as `sqlite_integrity`, `cipher_integrity` or `snapshots`. The command carries no scan targets and emits no paths, ownership values or database contents.

- `scan --summary --save DB KEYS DOMAIN RUN TARGET...` atomically stores a graph, coverage summary and location index. Every new scan needs its own opaque run ID.
- `history DB KEYS DOMAIN [AFTER_SEQUENCE]` lists at most 100 records in commit order. `coverage DB KEYS DOMAIN RUN` reads one typed summary.
- `trace DB KEYS DOMAIN RUN OCCURRENCE [AFTER_SEQUENCE]` follows one exact location across up to 100 same-scope runs per page. The occurrence ID can change after sorting. A missing occurrence is reported as null. Size and profile comparisons are withheld for different registry versions.
- `diff DB KEYS DOMAIN FIRST SECOND` compares only runs with equivalent normalized root sets, recursion and profile version. HMAC-SHA-256 tags use a per-catalog random key inside the encrypted database and separate scope and location labels. They never enter reports. The operation matches exact path bytes. A moved file can appear on both sides as separate locations. A change in size or profile does not establish a version change. One-sided observations never imply deletion. Missing scope and partial traversal cannot prove absence.
- `diff-location-coverage DB KEYS DOMAIN EARLIER -- LATER...` compares recorded locations after splitting a scope. Supply up to 4,096 distinct later captures in the same catalog domain and profile registry, with at most one million observations in the later set. The query deduplicates later locations and reports the number seen on each side and in both. It records how many later captures were partial. Counts describe the selections and their recorded observations. A location seen on one side leaves absence or deletion unproven.
- `diff-location-cohorts DB KEYS DOMAIN EARLIER... -- LATER...` compares two sets of recorded captures, such as the runs from successive partition plans. Supply one to 4,096 distinct runs per side in the same domain and profile registry. Every earlier sequence must precede every later sequence. The query deduplicates overlapping locations on both sides and returns the observation, distinct location and partial capture counts for each set, along with the shared and one-sided counts. The comparison is read-only and accepts up to eight million observations across both sets. Large requests use indexed tag ranges, each capped at 500,000 observations. Ranges partition the tags independently of capture scopes, so a location contributes once even if multiple capture scopes overlap. One-sided observations leave absence and deletion unproven.

For a larger bound refinement, compare disjoint groups of its verified captures against the same earlier run. Use the reviewed plan to establish that the groups have disjoint selected paths. Add the shared and later-only counts. The earlier-only count is the earlier location count minus the sum of the shared counts.
- `verify DB KEYS DOMAIN` runs SQLCipher page authentication, SQLite integrity and foreign-key checks and revalidates snapshots.
- `copy DB KEYS DOMAIN NEW_DB NEW_KEYS` makes an explicitly requested local encrypted backup or restore. Initialize the destination key separately for rotation. Use an empty, private destination and quiesce writers. The command writes `catalog.copy.sqlite`, reopens and verifies it, then publishes it as `catalog.sqlite` with an atomic rename that refuses replacement. It synchronizes the staged file before renaming and the directory afterwards. The source remains read-only.

Local SQLCipher uses DELETE rollback journals and `synchronous=EXTRA`. The additional directory sync makes the journal removal part of committing a write on the local Unix VFS. [Virtual disk interruption test](rust-migration.md#recover-after-a-virtual-disk-power-cut)

An interruption before publication may leave `catalog.copy.sqlite` and its journal. Regular catalog commands refuse that directory and preserve its contents. Use a fresh private destination if you need to repeat the copy. If the final name is present after an interrupted command, run `verify` to confirm the published catalog before relying on it. Keep the previous backup until independent restore verification.

To recover an interrupted catalog after its writer has stopped, select the directory containing `catalog.sqlite` and its rollback journal `catalog.sqlite-journal`. Create a separate empty directory with mode 0700. Use the original key directory and catalog domain.

```sh
dumbest-security recover-catalog DB KEYS DOMAIN NEW_DB
```

Before staging any files, the command tries to lock the original catalog for reading. If a SQLCipher writer still holds a lock or the filesystem refuses the lock, recovery stops. The lock prevents cooperating SQLCipher writers from acquiring a write lock while the command copies the source pair to `NEW_DB`. The process checks that the original file versions and directory stayed stable before SQLCipher rolls back the incomplete transaction on the staged files.

The command reopens the recovered copy read-only, verifies it and publishes it as `catalog.sqlite` without replacing an existing catalog. The original database and journal are opened only for reading. A missing journal, an unexpected sidecar or changed source files cause refusal. If staging has created any files, the command leaves them in place. Earlier committed captures remain available in the recovered catalog. Review the saved plan against it before resuming.

If you already prepared a separate pair with files named `catalog.copy.sqlite` and `catalog.copy.sqlite-journal` and mode 0600, use `recover-staged-catalog STAGED_DIR KEY_DIR DOMAIN` to apply the same rollback, verification and publication.

No keyring or hardware binding, trusted freshness counter, automatic key rotation or remote transfer is provided. A compromised account can access its files. The isolated test cases cover wrong keys, tampering, directory and file restrictions, copy, restore, conflict and coverage. Power-loss tests on the intended filesystem remain necessary.

## Reconcile verified formats across two captures

```sh
dumbest-security reconcile-formats DB KEYS domain.synthetic FIRST SECOND --format-status changed
```

The command joins exact recorded locations in two saved captures with the same roots, recursion policy and profile registry. Supply the captures in commit order. Each location includes the latest verified observations through the returned `window.through` sequence. Location status uses metadata and capture coverage. Format status describes the observations at that location. A path seen only on one side retains any verified report from that side. Use the [file object history](#follow-a-recorded-file-object) to investigate possible moves across paths.

Use `--format-status changed` to find differences in recorded observations. For two whole-file samples, the comparison includes format and credential-evidence labels. For two prefix samples, it compares header labels. Both comparisons require matching detector rules to assert a label change. `incomparable` covers differing rules, mixed whole-file and header samples, or sample times outside the required order. `missing_observation` selects paths observed in both captures with a report missing on either side. `unpaired_location` selects paths seen on one side. `--profile` and `--status` also accept the metadata filters from `reconcile`.

Each request examines up to 256 locations and returns up to 32 matches. An empty page can carry `window.next_after` when more locations remain. Continue with that value in `--after`, the reported evidence cutoff in `--through`, and the same filters. New reports stay beyond the pinned cutoff.

```sh
dumbest-security reconcile-formats-snapshot DB KEYS domain.synthetic FIRST SECOND |
  dumbest-security-desktop --reconcile-formats
```

The portable page also works with `from-reconcile-formats` on an anonymous stdin pipe. It carries typed coverage, numeric positions and closed detector labels. File paths and protected location tags stay in SQLCipher.

### Compare one credential rule across paired occurrences

```sh
dumbest-security reconcile-formats DB KEYS domain.synthetic FIRST SECOND \
  --credential-rule credential-pattern-uri-user-password \
  --credential-transition observed_only_in_second
```

`--credential-rule` reports each paired occurrence's assessment for the selected field, value kind or pattern. Where both samples can be assessed, the detector rule versions must match and their observation times must be increasing before the comparison reports a transition. A missing report, unpaired occurrence, different detector version, out-of-order time or unassessed sample gives an incomparable result with the reason. Each available sample still has its own assessment and, where applicable, the reason it could not be assessed.

Use `--credential-transition` to select `observed_only_in_first`, `observed_only_in_second`, `observed_in_both`, `no_match_in_either` or `incomparable`. An observation in just one capture requires an assessed sample with no match in the other capture. The result describes recorded detection evidence. Establishing a credential change or actual use requires separate evidence.

The rule and transition can be combined with the metadata, format and file-object filters. Keep the same rule, filter and cutoff when continuing beyond the current page. The version 3 page preserves the selection for the sealed pipe reader and the desktop. Those readers also accept version 1 and 2 pages.

### Compare explicitly aligned archived occurrences

Supply a JSON request on an anonymous pipe to pair specific ordinals across two captures in the same catalog. Use the capture run IDs and pair earlier and later positions explicitly. Captures must be in chronological order. Each position can participate in one pair. This association records the caller's selection. File continuity requires separate evidence.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"FIRST","later":"SECOND","credential_rule":"credential-value-literal","pairs":[{"earlier":{"ordinal":0},"later":{"ordinal":2}}]}' |
  dumbest-security compare-occurrence-formats DB KEYS domain.synthetic |
  dumbest-security from-occurrence-format-comparison
```

Select up to 128 pairs. The latest visible observation is used by default. Supply an exact `source_sequence` inside either position to select a historical revision. A requested revision must exist for that position at the cutoff. When a latest observation is unavailable, the pair remains visible and the comparison reports missing evidence. The snapshot pins one observation cutoff for both captures. Include the returned `through` in a later request to rebuild the same selection.

Set `"with_references":true` in the same request to attach workload declarations for each selected capture and occurrence. The result includes a separate `reference_coverage.through` watermark. Pass it as `references_through` alongside the original `through` to replay the same comparison. A zero reference cutoff selects the view before any attachments. The two sides retain their own workload numbers and declaration dates. Declarations can remain visible when the corresponding format observation is unavailable.

The version 2 snapshot carries this evidence for `from-occurrence-format-comparison` and `dumbest-security-desktop --occurrence-format-comparison`. Both readers continue to accept version 1 snapshots.

To evaluate the declarations at two dates, add `--reference-times FIRST_AT SECOND_AT` to `from-occurrence-format-comparison`. Give the effective dates in RFC3339, in order and at or after their respective captures. The optional `--references-known-at RFC3339` caps when a declaration could have been known and defaults to the second effective date. Each row's `workload_impact` lists the active declarations and counts the known declarations that start later or have ended. Each interval includes its start and excludes its end. In the desktop, apply the same filter under **Reference dates**. The report retains the original format and reference journal cutoffs.

The sealed reader reuses the whole-file, prefix and credential-rule comparisons from reconciliation. The portable snapshot carries the capture and profile positions, typed samples, source sequences and receipts. To review it in a trusted local Wayland session, pipe the snapshot to `dumbest-security-desktop --occurrence-format-comparison`. [PostgreSQL operation](postgres.md#compare-archived-formats-after-explicitly-aligning-occurrences)

### Show declared workload references beside the comparison

```sh
dumbest-security reconcile-formats DB KEYS domain.synthetic FIRST SECOND \
  --by-file-object --with-references \
  --credential-rule credential-pattern-uri-user-password \
  --credential-transition observed_only_in_first
```

Attach declarations to the saved captures with [`put-lineage`](#store-portable-workload-references). The comparison associates each declaration with its exact capture and occurrence ordinal. When an object moves and another takes over its original path, the references to the replacement stay with the replacement. Workload numbers are scoped to their capture. The report exposes each declaration's observation date and effective interval. These are potential consumers recorded by the declaration.

`--with-references` selects the latest reference receipt cutoff. Use `--references-through SEQUENCE` to select an earlier cutoff or continue a paged result. Keep both that cutoff and the format cutoff in `--through` when you continue with `--after`. The response's `reference_coverage` reports the receipt and total declaration count for each capture. Each row's `workload_references` contains only declarations targeting an occurrence in that row. A null receipt indicates no batch was visible at the selected cutoff.

The version 4 portable page contains the same bounded reference evidence for `from-reconcile-formats` and the desktop. Use the same flags with `reconcile-formats-snapshot` when producing that page. In the desktop, expand **Declared workload references** to see the capture-scoped workload IDs and dates. The reader continues to accept reconciliation versions 1 to 3.

#### Evaluate declared workload references at two dates

```sh
dumbest-security reconcile-formats-snapshot DB KEYS domain.synthetic FIRST SECOND \
  --by-file-object --with-references |
  dumbest-security from-reconcile-formats \
    --reference-times 2026-03-03T00:00:00Z 2026-03-04T00:00:00Z \
    --references-known-at 2026-03-04T00:00:00Z
```

The two RFC3339 dates apply to the first and second capture respectively. The dates must be in order and at or after their capture times. At each date, `workload_impact` lists the known declarations in effect and counts those that start later or have ended. A declaration is in effect from its inclusive start to its exclusive end. The optional common knowledge cutoff defaults to the second effective date and excludes declarations observed after that cutoff. Move the cutoff later to include a retrospective declaration. The archived format sequence cutoff selects the format evidence.

The same options work on a direct `reconcile-formats` query when references are included. Continue with the same reference dates, knowledge cutoff and both sequence cutoffs. The `reference_coverage` counts describe the archived attachment batches before date filtering. This analysis works on the returned occurrence pairs and preserves the capture scope of each workload.

For a saved page, select **Reference dates** in the desktop, enter the dates and apply them to see **Effective workload references**. Use **Show all declarations** to return to the original view. The archived page carries the declaration intervals so you can evaluate it at other dates through the sealed reader or desktop.

### Follow recorded file objects across paths

```sh
dumbest-security reconcile-formats DB KEYS domain.synthetic FIRST SECOND --by-file-object
dumbest-security reconcile-formats DB KEYS domain.synthetic FIRST SECOND --moved-only --format-status changed
```

Save both captures with `--record-move-evidence` or `capture-formats` during the same Linux boot. The object comparison requires compatible captures and increasing completion times. It pairs an object tag that appears exactly once in each capture. A matching tag can link different paths. An object that takes over the old path appears separately unless it has its own match.

`--moved-only` selects tag matches at different locations. The unfiltered object view also includes unmatched, ambiguous and untracked occurrences, with tagged counts for each capture. Use `--format-status unpaired_object` for these unmatched rows. The metadata status describes size or profile changes for a matched pair. The capture coverage and the presence of a unique matching tag determine the strength of the evidence. Establishing an actual rename or equality of credential values requires independent evidence.

The version 2 portable page works with the same snapshot reader and desktop view. When continuing with `--after` and `--through`, repeat the pairing mode and filters.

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

## Triage the catalog

`catalog-triage DB KEYS DOMAIN RFC3339` selects the latest saved capture for each normalized scope. A scope includes the normalized root set, recursion setting and profile registry version. The query opens one read transaction and returns the scan, identity and review watermarks used for the page.

Each partial capture produces a coverage entry with its counters and skip reasons, even when it yielded zero candidates. Each location enters the queue if it lacks an effective identity declaration, its latest effective declaration was withdrawn, or its review needs attention. Review evidence records the state, whether an owner is known, whether the decision came from an earlier scan of the same location and whether recorded size or profile changed. An identity membership belongs to its exact capture and occurrence. Numerical scan IDs refer to the sequence in `history DB KEYS DOMAIN`.

The RFC3339 timestamp evaluates identity and review declarations. The latest capture per scope is selected by commit order through `--scans-through`. Use `--identities-through` and `--reviews-through` to reproduce which declarations were known, including when a later correction was backdated. The query describes recorded evidence and cannot reconstruct the filesystem at the chosen instant.

A page considers up to 16 selected captures and returns up to 100 entries. To continue, pass all three returned cutoffs with the same timestamp and pass `next_after` as `--after SCAN:POSITION`. Position 0 is the coverage entry. Positions beginning at 1 correspond to location ordinals beginning at 0. The cursor can point to a location evaluated and omitted from the queue. An empty page with a continuation still has captures to evaluate. A null cursor ends the query.

Use `--profile LABEL` to queue only locations with that recorded [filename profile](file-profiles.md), for example `certificate`, `credential-config` or `unprofiled-file`. The catalog applies the filter before filling the page and retains the coverage gaps for every selected scope. Filtered pages carry `profile_filter` in schema version 2. Repeat that filter along with the cutoffs and cursor when continuing. The filename profile leaves format, contents and the identity of consumers unverified.

Open the same page in the desktop explorer using the catalog's own domain. The viewer shows evidence by scan and occurrence and filters between coverage gaps and locations on the open page.

```sh
dumbest-security triage-snapshot "$catalog_dir" "$key_dir" domain.synthetic 2099-01-02T00:00:00Z |
  dumbest-security-desktop --triage-snapshot
```

For a local inventory, substitute its domain, such as `domain.local`, and the RFC3339 effective time. You can apply the same filename profile and pagination flags. The viewer labels this page **Local catalog**. The exporter requires an anonymous output pipe and opens the encrypted catalog read-only.

`from-triage-snapshot` reads the [typed projection](../fixtures/triage-snapshot-v1.json) on an anonymous stdin pipe. A local page is wrapped in `local_metadata` and replays with `synthetic: false`. Keep the projection and the viewer within the trusted local session. The page carries allowlisted profile labels, counters, numeric evidence references and an owner-presence flag. Paths, scope and location tags, sizes, owner IDs, review purposes and file contents stay behind the source boundary. The envelope identifies the producer's selected mode.

## Review possible file moves

Use `scan --record-move-evidence --save` for two scans of the same synthetic directory within a single Linux boot. The scanner records version evidence for retained single-link files with the required attributes, including unprofiled files. It checks each recorded version again before returning the capture. A mismatch drops the affected candidate and marks the capture partial. Files with multiple hard links or missing version attributes can still supply metadata observations. Unique mount identifiers require Linux 6.8 or later. [Scanner checks](file-profiles.md#stable-directory-checks-and-candidate-budgets)

```sh
dumbest-security scan --summary --record-move-evidence --save "$catalog_dir" "$key_dir" domain.synthetic first "$fixture_dir"
mv -- "$fixture_dir/test.env" "$fixture_dir/renamed.env"
dumbest-security scan --summary --record-move-evidence --save "$catalog_dir" "$key_dir" domain.synthetic second "$fixture_dir"
dumbest-security move-candidates "$catalog_dir" "$key_dir" domain.synthetic first second
```

The local catalog saves keyed tags bound to its domain, scan scope and boot. It saves the tags and scan together. The query requires two enabled captures in commit order, the same scope and profile registry, and a matching boot. A possible move is a tag observed once in each capture at different recorded paths. The page shows the number of eligible observations per capture, both scan coverage flags, and each pair's occurrence IDs, profile labels and size-or-profile change flag. It returns up to 100 pairs in first-run occurrence order. Supply `next_after` with `--after` for the next page.

Reviewers need independent evidence to establish a rename operation, content equality, credential identity or rotation. Inode reuse with a colliding birth time, link and unlink sequences, or changes outside the observed sample can affect interpretation. Use [`assign-move`](#declare-membership-after-reviewing-a-move) when the evidence supports carrying an asset declaration to the destination. Existing scans without the option require fresh captures to participate. Protected tags are restricted to the local encrypted catalog and its encrypted copies.

### Inspect the captures behind a possible move

Select one exact pair from **move-candidates**. The catalog matches the protected tags at both endpoints and reads the recorded history in the same transaction. The endpoint completion times must be increasing. Each matching observation identifies whether the object was recorded at the origin, at the selected destination or at another location. A replacement at the original location appears in its own row evidence.

~~~sh
dumbest-security move-review "$catalog_dir" "$key_dir" domain.synthetic \
  first occ.00000 second occ.00000
~~~

The assessment distinguishes endpoint-only evidence, matches across all recorded captures and gaps in the record. Matches across the interval require complete metadata coverage, ordered times and a unique compatible observation at each recorded capture. An ambiguous observation, a scan without object tracking, a different boot or registry and an unmatched tag remain visible in the history. The result describes recorded observations. A rename operation requires separate evidence.

Each page contains up to 16 captures after the origin, including the destination on the final page. If **next_after** is present, submit it with **--after** and keep the original endpoint pair. A page that covers part of the interval shows its observations with an incomplete-window assessment. Add **--snapshot** and send the result to **dumbest-security from-move-review** or **dumbest-security-desktop --move-review** on an anonymous pipe. The sealed readers independently derive the assessment from the supplied projection.

### Archive a possible move review

Archive each page under a distinct report ID in a SQLCipher catalog at format 31 or later. The archive retains the producer's capture IDs, occurrence positions, coverage and continuation cursor. Listings include the derived assessment and the two endpoint positions. The archived reports remain readable after the original files change or from a verified encrypted copy.

~~~sh
set -o pipefail
dumbest-security move-review "$catalog_dir" "$key_dir" domain.synthetic +  first occ.00000 second occ.00000 --snapshot |
  dumbest-security put-move-review "$catalog_dir" "$key_dir" domain.synthetic review-1

dumbest-security list-move-reviews "$catalog_dir" "$key_dir" domain.synthetic
dumbest-security get-move-review "$catalog_dir" "$key_dir" domain.synthetic review-1 |
  dumbest-security from-move-review
~~~

An identical retry succeeds. Reusing an archive ID with different evidence fails. If the listing has a **next_after** cursor, pass it as the final argument to **list-move-reviews**. That cursor addresses the archive listing. The review's own **next_after** still addresses the original capture sequence. For an explicit transfer to a synthetic PostgreSQL catalog, use the [isolated broker](postgres.md#archive-a-possible-move-review).

### Follow a recorded file object

`file-object-history DB KEYS DOMAIN RUN OCC` follows a selected occurrence through later commits in the same scan scope. The original recorded path and the matching file-object tag are evaluated separately. For example, a later capture can show a different object tag at the original location and a match for the original object at a different location. Matches require a single occurrence of the tag in each capture and compatible kernel boot, scan scope and profile registry.

```text
file-object-history DB KEYS DOMAIN first occ.00000
file-object-history DB KEYS DOMAIN first occ.00000 --through 35 --after 17
```

Each row shows the target capture, its coverage, and any occurrence at the original location or with a matching tag. Once both captures have modification metadata, the matching-object row also records whether the observed modification times differed. Catalog format 23 records a separate keyed tag of the modification time for new enabled scans. A copy from an earlier format preserves the existing object tags and leaves older modification observations unavailable.

Local histories also compare the recorded modification and filesystem change times together. For synthetic histories, request this comparison with `--with-version-evidence`. A permissions change can yield `modified_time_changed: false` and `version_metadata_changed: true` for the same object. File size and filename profile still have their own comparison. Rows with evidence on both sides carry the new boolean, and pages containing it use schema version 6. Catalog format 26 added the protected evidence used for this comparison. Rows missing either recorded version omit the boolean. Establishing an actual change of file contents or credential values requires independent evidence.

For a bound NGINX or Apache certificate comparison, [review declared TLS key files](pki.md#follow-declared-tls-key-files-across-captures) to apply this evidence to the exact pair of selected declarations.

Pages contain up to 16 later captures. Pass the original `through` and the returned `next_after` as `--after` to continue. Numerical capture IDs correspond to the sequence in `history DB KEYS DOMAIN`. Deletion requires independent evidence.

```sh
dumbest-security file-object-history-snapshot "$catalog_dir" "$key_dir" domain.synthetic first occ.00000 |
  dumbest-security-desktop --file-object-history
```

Use the catalog's own domain, such as `domain.local`, to show a local metadata history in the same viewer. The export accepts the scan and pagination arguments for that domain. Identity and format evidence require `domain.synthetic`.

`from-file-object-history` reads either snapshot on an anonymous stdin pipe. The local metadata page is explicitly marked in the projection and replays with `synthetic: false`. Both projections carry capture numbers and times, profile labels, ordinals and comparison outcomes. They omit paths, file sizes, raw file modification and change times, and all keyed tags.

To see declared assets and versions alongside these observations, add `--identity-at` with an RFC3339 effective time. The query reads the decision for the origin, the occurrence at the original location in each capture and any matching object observed elsewhere. A matching object at the same location has one decision. Each decision carries its journal receipt when present. An absent declaration and an explicit withdrawal are distinct. A match never carries a declaration forward by itself.

```text
file-object-history DB KEYS DOMAIN first occ.00000 --identity-at 2026-03-06T00:00:00Z
file-object-history DB KEYS DOMAIN first occ.00000 --through 35 --after 17 --identity-at 2026-03-06T00:00:00Z --identity-through 92
```

The same effective time controls every decision, including decisions for a capture observed on a different date. To continue with `--after`, pass the original effective time and both cutoffs. Set `--through` to the page's `through` and `--identity-through` to its `origin_decision.through`. `file-object-history-snapshot` accepts the same flags for `domain.synthetic`. This projection uses version 2 and a 32 KiB limit. The sealed CLI and desktop also read earlier metadata-only pages. Journal declarations give the operator's recorded asset and version, while the filesystem observations provide independent evidence about the selected object and location.

### Compare declared format evidence in file history

In the synthetic catalog, add `--with-format-evidence` to a history query with `--identity-at`. The catalog reads the effective [format declaration](#attach-format-evidence-to-an-identity-event) for the exact identity event at each occurrence. The original location and a matching object at another location get separate results. A replacement at the original location can therefore contribute different evidence from the relocated object in the same capture.

```sh
dumbest-security file-object-history DB KEYS domain.synthetic first occ.00000 \
  --identity-at EFFECTIVE_AT --with-format-evidence
```

The CLI compares complete samples observed in time order and presents the recorded observations at both ends when detector rules differ. Header samples, withdrawn declarations and missing declarations have explicit comparison statuses. These comparisons describe changes in declared observations. Establishing equality of file contents or credential values requires separate evidence.

The version 3 snapshot carries the redacted declarations and a separate format journal cutoff. Continue with the same `--identity-at`, the original `--through` and `--identity-through`, and `--formats-through` from the page's `format_evidence.through`. Export with `file-object-history-snapshot` and replay using `from-file-object-history` or the desktop `--file-object-history` viewer. Both readers derive comparisons from the validated declarations. The portable page limit is 64 KiB.

The PostgreSQL broker can populate the same declaration history alongside its archived observations and identity decisions. [PostgreSQL replay](postgres.md#compare-declared-formats-beside-verified-observations)

### Compare verified observations in file history

```sh
dumbest-security file-object-history DB KEYS domain.synthetic first occ.00000 --with-verified-formats
```

The history attaches the latest report from the occurrence journal for each exact occurrence through the returned `verified_formats.through` sequence. Commands such as `capture-formats` and `observe-occurrence-formats` write to this journal before identity assignment. The original location and a matching object at another location get separate results. The query also accepts the identity and declared-format options when a review needs evidence attached to identity events.

Whole-file pairs use the recorded format and credential evidence comparison. A pair of header samples compares only the recorded labels and reports a label change when the detector rules match. The output shows both labels with their rule versions when the rules differ. Mixed header and whole-file samples retain their endpoint observations and return an unavailable comparison. The observations describe the recorded detector results. Establishing equality of file contents or credential values requires separate evidence.

Continue with `--after` from `next_after`, the original capture cutoff in `--through`, and the verified cutoff in `--verified-formats-through`. Both cutoffs are required to resume a verified page. The version 5 portable page is limited to 96 KiB and keeps the capture and occurrence positions, numeric observation sequences and closed labels. Export it with `file-object-history-snapshot` and open it with `from-file-object-history` or the desktop `--file-object-history` viewer.

To reconstruct the verified observations from a PostgreSQL archive, export the version 1 history page with its capture window and import the matching scan projections and observations separately. The broker attaches observations using its own import cutoff. The local catalog supplies the location and object comparison outcomes. An optional identity query adds the decisions recorded in the destination journal. [PostgreSQL replay](postgres.md#review-a-file-history-from-archived-observations), [identity evidence](postgres.md#include-identity-decisions-beside-the-archived-observations)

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

### Declare membership after reviewing a move

Use the source occurrence's effective declaration from `identity-at` and the destination occurrence from `move-candidates`. Choose the destination version explicitly. In this example, source event 1 supplies the asset ID and the reviewer chooses version 8. The destination event ID is 2. Its predecessor is 0 for an occurrence with no earlier declaration.

Open the pair's [recorded capture interval](#inspect-the-captures-behind-a-possible-move) to see the observations and gaps behind the review.

```text
identity-at DB KEYS domain.synthetic first occ.00000 EFFECTIVE_AT
assign-move DB KEYS domain.synthetic second occ.00000 2 0 1 8 EFFECTIVE_AT
identity-at DB KEYS domain.synthetic second occ.00000 EFFECTIVE_AT
```

The effective time must be at or after both scan completion times. Within one write transaction, the catalog checks the saved candidate pair, verifies the source declaration is active at that time, checks the destination predecessor and appends the membership. An exact retry returns the original sequence. Later source corrections can affect later reviews. Earlier committed decisions retain the source event they cited.

`identity-at`, `members` and `identity-events` expose the source event, run and occurrence under `move_basis`. `verify` and encrypted copying check the supporting pair and replay source membership at the original commit watermark. The recorded decision remains a declaration and carries the destination version selected by the operator.

## Resolve and compare declarations

`identity-at` starts from one occurrence in a saved scan and returns its effective declaration and the sequence watermark. A withdrawal includes the withdrawing event with empty asset and version. An occurrence with no effective declaration has an empty declaration field.

```text
identity-at DB KEYS lab r2 occ.00000 2026-03-03T00:00:00Z --through 2
compare-identities DB KEYS lab r1 r2 2026-03-03T00:00:00Z --through 2
```

`compare-identities` accepts two runs in commit order in the same encrypted catalog. The runs may have different scopes. Both share the requested effective instant and the journal watermark. The comparison groups their effective declarations by asset ID, gives each run's total and lists up to eight occurrence examples per side with the profile, declared version and supporting event. Unassigned and withdrawn occurrences do not contribute to any group.

If each run contributes exactly one occurrence for an asset, the pair reports whether the protected locations match and whether the declared versions agree. Multiple occurrences remain visible and yield no single pair. A differing location means the declarations name different recorded paths. The evidence can support a rename investigation while copies, identity of the filesystem object and equality of contents remain unresolved. Both scan coverage indicators are included. A group missing on one side establishes only a lack of declarations in that view.

Pages contain at most 100 asset groups. Continue with `--after NEXT_AFTER`, the same effective instant and the returned `--through` watermark. The cursor is an asset ID. The query leaves the recorded scan graphs and journals unchanged. It returns no paths, location tags or file contents.

### Open a capture comparison in the desktop explorer

Pipe the synthetic comparison directly into the read-only window in a trusted local Wayland session.

```sh
dumbest-security compare-identities "$catalog_dir" "$key_dir" lab r1 r2 2026-03-03T00:00:00Z --through 2 |
  dumbest-security-desktop --capture-comparison
```

The window shows metadata coverage for each capture, the effective instant, the journal cutoff and any next-page cursor. Expand an asset group to inspect the two sets of example occurrences with their declared versions and supporting events. The coverage and location comparison come from the catalog that created the page. A PostgreSQL page displays location comparison as unavailable.

The desktop and `dumbest-security from-capture-comparison` accept the same versioned response from either catalog on an anonymous stdin pipe. Use the CLI reader to validate and replay a page without opening a catalog or a window. To view a continuation, request the next page from the same catalog and keep the original effective instant and journal cutoff.

### Open an occurrence in the desktop explorer

For a synthetic catalog, pass the saved run and occurrence to `identity-occurrence-snapshot`. The desktop shows the effective decision and up to 100 declarations in append order at the same identity cutoff. Scheduled declarations can appear in the history before they take effect. An explicit withdrawal remains visible as an event.

```sh
dumbest-security identity-occurrence-snapshot /ABS/DB /ABS/KEYS domain.synthetic r2 occ.00000 2026-03-03T00:00:00Z --through 2 |
  dumbest-security-desktop --identity-occurrence-snapshot
```

Pipe the same export to `dumbest-security from-identity-occurrence-snapshot` for JSON. With no `--through`, the exporter uses the latest journal sequence. To open another page, pass the displayed continuation sequence as `--after` and keep the original `--through` and timestamp. The projection uses a catalog-local capture number and contains only declaration receipts and their source coverage.

Compare two effective dates for the same occurrence with `identity-occurrence-comparison`. Both decisions use one journal cutoff and appear beside one shared history page.

```sh
dumbest-security identity-occurrence-comparison /ABS/DB /ABS/KEYS domain.synthetic r2 occ.00000 2026-03-01T00:00:00Z 2026-03-03T00:00:00Z --through 2 |
  dumbest-security-desktop --identity-occurrence-comparison
```

Pipe the same export to `dumbest-security from-identity-occurrence-comparison` for JSON. The result identifies the difference between the two decisions, such as a withdrawal, a reassignment, a version change or an updated declaration. The history includes the effective and recording times of each receipt on that page. It can contain decisions made between the two dates or scheduled for later. To continue, pass `--after` with the returned continuation sequence and keep both dates and the original `--through`. The comparison describes the recorded assignments. Runtime use remains unverified.

### Review the declaration history of an asset

Use the numeric asset ID to review declarations across captures in a synthetic catalog. Each row gives the recorded declaration and its immediate predecessor for the same occurrence. A row is included when either declaration names the selected asset. This keeps corrections, assignments away from the asset and withdrawals visible in its history.

~~~sh
set -o pipefail
dumbest-security identity-asset-history "$catalog_dir" "$key_dir" domain.synthetic 7 |
  dumbest-security from-identity-asset-history
~~~

The history lists up to 32 rows in journal sequence order. Each receipt has separate recording and effective times, so scheduled and backdated decisions can appear out of effective-date order. Use the [effective identity view](#query-the-lineage-of-a-declared-asset) to resolve membership at a particular date. Partial source coverage is recorded on each row.

To continue, supply both `--after NEXT_AFTER` and the original `--through THROUGH` from the returned page. The cutoff fixes the visible journal prefix. The page carries catalog-local capture numbers and occurrence ordinals. The raw page requires an anonymous output pipe and also feeds `dumbest-security-desktop --identity-asset-history`. [PostgreSQL replay](postgres.md#review-the-declaration-history-of-an-asset)

### Browse the identity declaration journal

Use the synthetic catalog to read up to 32 declarations across all captures in append order. The page includes corrections, withdrawals and their immediate predecessors. It carries the recording and effective times, numeric capture and occurrence positions, and source coverage.

~~~sh
set -o pipefail
dumbest-security identity-journal "$catalog_dir" "$key_dir" domain.synthetic |
  dumbest-security from-identity-journal
~~~

Continue with `--after NEXT_AFTER --through THROUGH` using the previous page's cursor and cutoff. A new append does not alter a pinned page. The reader checks the sequence range, the available predecessor links and the continuation. Use `dumbest-security-desktop --identity-journal` to open the same page. This portable view omits local run names and the source of a move-based assignment. Use the existing local `identity-events` command to see that additional evidence. [PostgreSQL journal](postgres.md#browse-the-identity-declaration-journal)

### Replay effective changes to an asset across captures

`identity-asset-timeline` shows when an occurrence entered the asset, moved to a different version or asset, was withdrawn, or was restored. The effective assignments at `START` form the baseline. The result includes changes after `START` through `END`, inclusive. Each change includes the effective declaration at that instant and the decision just before it.

~~~sh
set -o pipefail
dumbest-security identity-asset-timeline "$catalog_dir" "$key_dir" domain.synthetic 7 2026-03-01T00:00:00Z 2026-03-03T00:00:00Z |
  dumbest-security from-identity-asset-timeline
~~~

The greatest journal sequence effective at an instant determines the decision. A backdated correction can supersede an earlier scheduled declaration before its effective date. If several declarations for one occurrence share an effective instant, the cutoff determines which of those sequences is visible and the greatest visible one applies. Renewing the same asset and version leaves the membership unchanged and is available in the [recorded declaration history](#review-the-declaration-history-of-an-asset).

Pages contain up to 32 changes ordered by effective time and then sequence. Use both values from `next_after` with `--after EFFECTIVE_NS SEQUENCE`, along with the same dates and the original `--through`. The time also accepts RFC3339. The export can feed `dumbest-security-desktop --identity-asset-timeline` on an anonymous pipe. The window shows the before and after decisions with the source coverage. [PostgreSQL replay](postgres.md#replay-effective-changes-to-an-asset-across-captures)

### Query the lineage of a declared asset

`identity-view` builds a read-only graph for one asset from the same effective membership decisions used by `members`. Supply the numeric asset ID and an effective instant. The result includes the journal sequence watermark and a map from projected occurrence IDs to the original run, occurrence and supporting event. Reviewed moves include their source event in this map.

```text
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT lineage asset.7
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 catalog
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 identity occ.2.00000
```

The view uses `asset.ASSET`, `version.ASSET.VERSION` and `occ.SCAN_SEQUENCE.ORDINAL` identifiers. The graph retains the inventory evidence and coverage of contributing scans, including metadata observations for unprofiled occurrences captured with registry 4 or later. Each membership assertion carries the journal record time and the operator's effective time. Backdated decisions can therefore cite a scan observed later. Use the returned `through` watermark to replay the same knowledge after later corrections.

The graph represents a page of up to 100 effective memberships, with an exclusive `next_after` based on journal sequence. Continue using the same asset, effective instant and `--through`, and pass the cursor as `--after NEXT_AFTER`. Queries operate on the selected page. The view supports `overview`, `catalog`, `find`, `identity`, `lineage` and `impact`. Version and occurrence links are declared, and the graph carries partial knowledge of the asset.

### Check declared locations in a later scan

Supply `--compare-locations RUN` to check the locations on the selected identity page against one saved scan in the same encrypted catalog.

```text
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 --compare-locations rescan impact asset.7
```

The target must have been committed and observed after the scan that supplied the member for its comparison to apply. The effective instant selects journal decisions, and the explicitly named target supplies separate observation evidence. `location_comparison` records the target, its observation time, its profile registry version and its coverage.

| Member location status | Evidence |
| --- | --- |
| `reobserved` | The target recorded the same path. The observation gives the target's occurrence ID and profile. `metadata_changed` compares size and profile when both scans use the same registry and is null otherwise. `same_scope` compares the normalized scan roots and recursion setting. |
| `not_observed` | A complete target scan of the same scope and profile registry has no candidate at that path. |
| `unknown_partial_coverage` | A matching scope and registry have no candidate at that path, and the target coverage is partial. |
| `different_scope` or `different_profile_registry` | The target recorded no match and the scope or registry differs. |
| `target_not_later` | The target's commit order or observation time does not follow the member's source. |

Location evidence describes candidate observations. Impact paths still derive from declared membership. A deletion or asset identity requires independent evidence. Paths and comparison tags stay inside the encrypted catalog.

### Show location reviews alongside an identity

`--with-reviews` adds the [effective scoped review](#location-reviews-and-corrections) to every member on the page. The response includes `reviews_through`. Pin it with `--reviews-through N` to replay the review journal separately from identity membership and workload attachments.

```text
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 --with-reviews impact asset.7
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 --reviews-through 3 catalog
```

Each member's `review` has the same owner, purpose, state and attention flags returned by `reviews`. The `anchor` names the supporting scan, occurrence, event sequence, effective time and record time. A member without an effective review has a pending state and a null anchor. Reviews carried from another capture at the same path still require attention. Each annotation and its numeric owner apply within the recorded scan scope. Impact paths derive from the identity and reference evidence.

### Include declared workload references

In a synthetic catalog from format 15 onward, use `--with-references` to include [stored workload references](#store-portable-workload-references) anchored to the scans and exact occurrences on the page. A reference contributes to the graph from its declared start up to, but excluding, its end. The observation time remains attached to the evidence, including retrospective declarations. The view derives declared impact paths through `REFERENCES`. Actual use or authentication requires separate evidence.

```text
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-references impact asset.7
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 2 --references-through 1 impact version.7.5
```

The reported `references_through` is the attachment sequence cutoff. Pin it with `--references-through N` to reproduce the view after new attachments. The identity `--through` watermark controls membership separately. The two watermarks are read in the same catalog transaction. Each page with references contains up to 32 memberships and uses the same `next_after` cursor. Workload IDs use `workload.SCAN_SEQUENCE.NUMBER` so two scans can reuse the same local number independently.

### Attach format evidence to an identity event

In a format 19 synthetic catalog, specify the identity event shown in `identity-view`, the preceding format evidence sequence for that event, and a sample position from a saved format report. Use sequence `0` for the first declaration. The effective time must be at or after the identity declaration's effective time and the sample's observation time.

```text
declare-identity-format DB KEYS domain.synthetic 11 0 EFFECTIVE_AT FORMAT_RUN 0
identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-format-evidence overview
declare-identity-format DB KEYS domain.synthetic 11 1 LATER_AT --clear
identity-view DB KEYS domain.synthetic 7 LATER_AT --formats-through 1 overview
```

Use the sequence returned by a successful declaration as the prior for a correction or withdrawal. The view returns `formats_through` for replay and pagination. Each member's `format_evidence_head` gives the latest declared sequence through that cutoff, including declarations whose effective date is still ahead of the view. `format_evidence` contains the effective declaration. A withdrawal has an empty sample field. The view preserves prefix-only status and the detector's original rule version and labels. The association is a declaration about one identity event. A later identity event needs its own declaration. For the equivalent synthetic workflow with numeric report IDs, use the [PostgreSQL format attachment journal](postgres.md#attach-format-evidence-to-an-identity-event).

### Observe format evidence at a recorded occurrence

Save a fresh scan with `--record-move-evidence` in a format 26 synthetic catalog and declare an asset and version for the selected occurrence. Use `observe-identity-format` with that event, its preceding format sequence, and the exact local file path.

The default scan creates occurrences for eligible files without a name profile. Such occurrences can receive the same identity declarations and verified format evidence. [Unprofiled inventory](file-profiles.md#inventory-unprofiled-files)

```sh
dumbest-security observe-identity-format DB KEYS domain.synthetic EVENT PRIOR OBSERVED_AT EFFECTIVE_AT FORMAT_RUN ./synthetic.env
```

The catalog checks the event, recorded location, size, Linux boot and file-object attributes before authorizing a separate sealed worker to read up to 8,192 bytes from the selected regular file. It compares both modification time and inode change time. Replacing the file or changing it and restoring its modification time can therefore invalidate the match. The worker checks the pinned descriptor against the supplied version and verifies that the metadata stays stable across the read. The check establishes equality of the recorded attributes. Proving the historical bytes requires independent evidence.

The catalog commits the redacted format report, its verified local origin and the declaration in one transaction. Identical retries return the same sequence. A report created by `observe-identity-format` belongs to its original identity event. Identity evidence views, file history and temporal comparisons retain `source_verification: "recorded_file_version"` on the effective declaration. The desktop displays “Recorded file version matched”. Files from captures made before format 26, or without the necessary attributes, require a fresh tracked scan and identity event for this workflow.

Portable identity pages use schema 3 and file-history pages use schema 4 when they carry the source marker. The reader requires a whole-file sample at position zero, observed at or after the contributing scan completed. Earlier schemas preserve their original representation. A portable marker reports the producer's recorded verification. Trust in the claim follows the provenance of the snapshot.

Use an observation time at or after the scan completion and an effective time at or after the observation and the identity event. Both are explicit synthetic timestamps. This workflow uses the local encrypted catalog.

#### Observe several recorded occurrences together

Supply one to 64 distinct files with their identity events, preceding format sequences and new report run IDs. Each group uses the same observation and effective times. The files may come from different recorded scans.

```sh
dumbest-security observe-identity-formats DB KEYS domain.synthetic OBSERVED_AT EFFECTIVE_AT -- \
  EVENT_A PRIOR_A FORMAT_RUN_A ./synthetic.env \
  EVENT_B PRIOR_B FORMAT_RUN_B ./synthetic-extensionless
```

The launcher checks the entire selection against the catalog and approves one isolated worker. The worker checks all selected versions before reading, reads up to 8,192 bytes per file and checks the full selection again before handing samples to the format parser. The catalog commits all reports, origins and declarations together. A changed file or a conflict in any declaration aborts the operation. The `items` array contains one receipt per group in input order. An identical retry against the same recorded file versions returns the original sequences.

### Observe format before declaring an identity

In a catalog at format 27 or later, save a scan with `--record-move-evidence`. Select one to 64 distinct occurrences in that scan and supply their exact local paths. Registry 4 includes eligible files whose names match no profile.

```sh
dumbest-security observe-occurrence-formats DB KEYS domain.synthetic SCAN OBSERVED_AT -- \
  occ.00000 FORMAT_RUN_A ./synthetic-extensionless \
  occ.00001 FORMAT_RUN_B ./synthetic.env
dumbest-security list-occurrence-formats DB KEYS domain.synthetic SCAN occ.00000
```

The worker checks the same recorded attributes and uses the same 8,192-byte limit per file as the identity workflow. The entire selection commits together. The returned sequences belong to the occurrence format collection. Each listing returns up to 16 reports for the selected occurrence in sequence order. Pass `next_after` as the final argument to request the next page. Reports added during pagination can appear on a later page. Listings carry redacted sample labels and the recorded verification marker.

For owner-authorized real inputs, choose a separate opaque domain such as `domain.local` when saving the scan, then pass that same domain to `observe-occurrence-formats`, `list-occurrence-formats` and the direct `file-object-history --with-verified-formats` query. Observation receipts and listings include `synthetic: false`. Version and location bindings use the catalog's authenticated domain. Changing the domain argument, selecting an unrecorded path or changing the recorded file version refuses the observation. Unbound report import remains fixture-only. The ordinary `verify` and checked `copy` operations preserve these local observation origins.

```sh
dumbest-security scan --summary --record-move-evidence \
  --save DB KEYS domain.local capture -- /authorized/local/scope
dumbest-security observe-occurrence-formats DB KEYS domain.local capture OBSERVED_AT -- \
  occ.00000 FORMAT_RUN /authorized/local/scope/selected-file
dumbest-security list-occurrence-formats DB KEYS domain.local capture occ.00000
dumbest-security file-object-history DB KEYS domain.local capture occ.00000 \
  --with-verified-formats
```

Use the actual occurrence selected from the private inventory and a timestamp at or after capture completion. The example ordinal is not a path lookup. Keep the catalog, keys and reports in checked private local storage. These observations contain closed labels, not secret values or content excerpts. Prefix reads retain their incomplete-content marker. An unreadable, unsupported, stale or refused selection does not establish that a credential is absent.

A refused explicit observation exits with status 1 and keeps the `verified_format_refused` error. Its fixed `reason` distinguishes source metadata refusal, failed approval against the saved capture, catalog access or write failure and reader failure. `source_access_denied` means the kernel denied the isolated reader access to the pinned source. It leaves no format report. The reader sends only a fixed control frame for that case; paths, OS error text and source content are omitted. An earlier catalog approval failure takes precedence over the reader diagnostic. These reasons describe the failed step, not an assurance that all other steps would succeed.

After deciding the identity, assign it to the occurrence and use `declare-identity-format` with that event, the format run ID and sample position `0`. These native commands accept the capture's actual domain, including `domain.local`. The declaration retains `source_verification: "recorded_file_version"` or the explicit prefix marker. The report belongs to the exact scan and occurrence that supplied it. Changes to the file after the read leave the archived evidence available for that recorded occurrence. Automated pending-content capture and the remaining portable identity and bound-connector reports still require further local provenance support.

#### Attach verified evidence to a local identity

```sh
dumbest-security assign DB KEYS domain.local SCAN occ.00000 EVENT 0 ASSET VERSION EFFECTIVE_AT
dumbest-security declare-identity-format DB KEYS domain.local EVENT 0 EFFECTIVE_AT FORMAT_RUN 0
dumbest-security identity-view DB KEYS domain.local ASSET EFFECTIVE_AT \
  --with-format-evidence overview
```

Use the identifiers and occurrence from the private capture, and an effective
time at or after the identity declaration and content observation. Local
receipts, direct identity views and declared format evidence retain
`synthetic: false`. The relationship is an operator declaration, not inferred
proof of ownership, credential reuse or runtime consumption. An unrelated
occurrence's report is refused. A report produced directly for an identity event
cannot be transferred to a later correction of that event. A correction starts
with no declared format evidence until explicitly associated again.

`observe-identity-format` and `observe-identity-formats` also accept the actual
local domain. They keep the recorded-file checks and commit reports, origins
and declarations together. A conflicting member rolls back the full batch.
Local catalogs refuse unbound reports even when their sample syntax is valid.
`--clear` withdraws a declaration using its current prior sequence. Use
`--formats-through` on a direct identity view to replay an earlier evidence
cutoff. Checked catalog copies preserve both occurrence-bound and event-bound
report origins.

#### Observe larger Terraform state files

Save a tracked scan with `scan --record-move-evidence --save`. In a format 48 SQLCipher catalog, select up to four recorded UTF-8 state files by occurrence and exact path. Each file can be up to 1 MiB. Use `copy` to upgrade an older catalog into a new destination.

```sh
dumbest-security observe-occurrence-formats DB KEYS domain.synthetic SCAN OBSERVED_AT \
  --terraform-state -- occ.00000 FORMAT_RUN ./synthetic-state
```

The worker checks the whole document for the supported Terraform state shapes. It applies the existing JSON nesting and key-length limits and allows up to 4,096 entries per map or array. All selections must pass version checks and parsing before the batch commits. The observation records a whole-file read with the extended state marker. Earlier headers remain visible at their original sequence cutoffs.

Automatic observation still uses the general 8 KiB budget. After an extended read, [format coverage](#review-saved-format-coverage) and [evidence queries](#review-format-evidence-across-a-capture) classify the occurrence as read at the new cutoff. The PostgreSQL broker uses the extended state marker when reviewing transferred observations above the general budget. [Terraform sensitivity evidence](file-profiles.md#find-sensitivity-evidence-in-terraform-state)

#### Review Terraform resource evidence

The explicit reader records the total number of resources, counts by evidence kind and positions for the first 32 marked resources in a state. Positions start at zero and belong to that observation. Raw state counts individual instances in file order. A state export lists resources in the root module first and follows child modules in document order. A resource with several marked values can contribute to several counts.

```sh
dumbest-security capture-format-impact DB KEYS domain.synthetic SCAN \
  terraform-state-json credential-value-literal --as-of EFFECTIVE_AT --snapshot |
  dumbest-security-desktop --capture-format-impact
```

The [impact query](#evaluate-all-declared-consumers-in-a-capture) uses declarations attached to the file occurrence. When the query includes one credential value kind, the report also shows the number of matching resources and the matching positions among the retained rows. A file can match through an output even when its resource count for the selected evidence is zero. Use `list-occurrence-formats` to see the saved counts and positions without attaching workloads. Reports from earlier detector versions reopen with their original file-level evidence.

#### Observe headers in larger files

```sh
dumbest-security capture-formats DB KEYS domain.synthetic SCAN FORMAT_RUN_PREFIX --with-headers -- ./synthetic-root
```

In catalog format 28, `--with-headers` also works with `observe-occurrence-formats` and `observe-pending-formats`. It includes tracked files above 8,192 bytes and keeps the read capped at the first 8,192 bytes. Files at or below the limit still receive whole-file analysis. The same full file version, including recorded size and change time, must match before and after the read.

The worker uses only supported header recognizers for a prefix. It reports an unrecognized header with the same prefix-only marker. The occurrence listing and identity declaration call this verification `recorded_file_prefix`. The portable review and desktop show the sample as prefix-only. Credential coverage for a prefix remains unassessed. To revisit oversized entries after a regular run, omit `--after` so selection can start at the earliest pending occurrence.

### Locate a recorded occurrence in a local terminal

Select up to 64 distinct occurrence IDs from a saved scan and repeat its original roots and recursion policy. Use `--no-recursive` for a shallow scan or `--files` for an exact-file partition. The command displays matched paths on a terminal. Portable reports continue to use opaque positions.

```sh
dumbest-security locate-occurrences DB KEYS domain.synthetic SCAN occ.00000 occ.00012 -- ./synthetic-root
```

Use the domain configured for the catalog. For a partitioned local inventory, supply the original entry on anonymous stdin with `--partition-stdin`. The entry supplies both the roots and the scope. For example, to locate occurrence 0 in the first partition of a saved plan stream:

```sh
jq -sc 'map(.partitions[]) | .[0]' private-plan.ndjson |
  dumbest-security locate-occurrences DB KEYS domain.local lab-scan-00001 occ.00000 \
    --partition-stdin
```

Evidence and read-gap filters require the synthetic domain.

The read-only SQLCipher query first checks the saved scope. A metadata-only traversal matches each selected occurrence by its protected location, file-object attributes and modification and change times. A version match requires a capture from the current kernel boot. The query can find an occurrence whose traversal position has shifted, including one with a saved format observation or above the content read limit. A replaced, edited or moved file returns `unresolved` for the old occurrence. Use [file object history](#follow-a-recorded-file-object) to find a later occurrence and locate it against its own capture and scope.

`untracked` means there is no recorded file version to match. `metadata_complete` is null if no tracked selection required traversal. Use `--max-entries N` when additional visits are needed. Exit status 2 reports unresolved selections or partial coverage and can still include confirmed paths. Out-of-scope requests and redirected output fail without paths. Terminal-safe UTF-8 paths appear as `path` and other native names appear as exact bytes in `path_hex`. A match describes the verified metadata at the time of traversal.

#### Find the current file at a recorded location

Use `--include-location-only` to include a regular file present at the recorded location when its version cannot be confirmed. This is useful after a reboot, after a file changes or when the capture only recorded its location. The same saved scope, profile registry and metadata traversal rules apply.

```sh
dumbest-security locate-occurrences DB KEYS domain.synthetic SCAN occ.00000 \
  --include-location-only -- ./synthetic-root
```

`location_only` results use `location_path` or `location_path_hex` and contribute to exit status 2. A verified version still uses `matched` and `path` or `path_hex`. The location result describes the regular file seen at the recorded address during this traversal. It establishes no continuity of file identity, version or contents. In an evidence search, the retained observation remains associated with the archived occurrence. A fresh capture can establish a version and new evidence for the current file.

#### Locate occurrences by archived evidence

Select one label or two distinct labels from the same observation. Add `--profile LABEL` to select a saved inventory profile.

```sh
dumbest-security locate-occurrences DB KEYS domain.synthetic SCAN \
  --evidence xml-document --evidence credential-value-literal -- ./synthetic-root
```

The read-only query checks the original scope and selects one page of up to 16 archived matches before rechecking their current versions. It reports the archived capture coverage, match counts and the observation sequence and prefix status for each result. A file can retain archived evidence while its path lookup reports `unresolved`. A selector with no matches skips the metadata traversal. The match count describes the recorded evidence at the selected cutoff.

To continue, repeat the same evidence and profile with `--through` set to `evidence.window.through` and `--after` set to `evidence.window.next_after`. The saved evidence selection stays pinned across pages. Each invocation verifies the current metadata independently. Exit status 2 also covers an incomplete archived capture.

#### Locate occurrences with incomplete reads

```sh
dumbest-security locate-occurrences DB KEYS domain.synthetic SCAN \
  --read-gap awaiting-observation --profile unprofiled-file -- ./synthetic-root
```

Select one reason from `any`, `awaiting-observation`, `above-read-limit`, `file-version-unavailable` or `prefix-only`. The terminal reports the archived reason separately from the result of checking the current file. A file can still appear in a pinned pending-read selection after a later observation, or report `unresolved` after the saved version changes. Only header-only observations have an observation sequence in this output.

The `read_gaps` summary includes the total matching occurrences and the coverage at the selected cutoff. Each page contains up to 16 matches. Continue with the same reason and profile, `--through` from `read_gaps.window.through`, and `--after` from `read_gaps.window.next_after`. Use `--include-location-only` to check the current regular file at a location whose saved version cannot be confirmed. The locator reads metadata and leaves the catalog unchanged.

### Review format evidence across a capture

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN --pending
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN --evidence json-object
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --profile unprofiled-file --pending |
  dumbest-security from-occurrence-format-review credential-coverage potential-credential-field
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --profile unprofiled-file --evidence cargo-registry-credentials \
  --evidence credential-value-literal |
  dumbest-security-desktop --occurrence-format-review
```

The review uses the latest verified format report for each occurrence at the returned `window.through` cutoff. `--evidence` selects an exact recorded label. `--pending` selects entries whose recorded attributes and size permit a whole-file verification attempt. The coverage counts describe the entire capture, including unobserved files above the whole-file read limit and files without recorded version evidence. The capture's `complete` field reflects metadata coverage within the requested scan scope.

For authorized real captures, pass their actual catalog domain, such as
`domain.local`, to the same review command. These pages use schema 10 and
`source: "local_catalog"`. The marker remains present for assessments, profile
and evidence filters and later pages. Schemas 1 through 9 retain their synthetic
fixture meaning and wire representation. A local page without its source
marker, an unknown marker or a mismatched schema is refused. The source is the
producer's claim, not a signature or proof of authenticity.

```sh
dumbest-security review-occurrence-formats DB KEYS domain.local SCAN --assess-all |
  dumbest-security-desktop --occurrence-format-review
dumbest-security review-occurrence-formats DB KEYS domain.local SCAN --assess-all |
  dumbest-security from-occurrence-format-review credential-survey
```

The desktop labels this input “Source: local catalog”. Derived CLI views retain
`synthetic: false`. These catalog-only commands use the archived observations
even when the source files have subsequently moved or become inaccessible.
Occurrences without a successful archived observation remain unobserved; this
page does not persist or reconstruct the reason for an earlier failed read.
Local reviews currently refuse `--with-references` and `--references-through`:
the existing fixture declaration contract cannot establish local consumers.

Each page contains up to 16 occurrences in scan ordinal order. To continue, pass `window.next_after` to `--after` and keep the same `--through` cutoff and filter. Later observations leave that earlier page replayable. Use the resulting ordinal to [list the occurrence's archived report IDs](#observe-format-before-declaring-an-identity) when attaching evidence to an identity. The review and the desktop use only the saved metadata and typed format evidence.

Use `--profile LABEL` to select an inventory profile, including `unprofiled-file`. This can accompany `--pending` or `--evidence LABEL`. The `profile_coverage` includes every occurrence with that profile at the chosen cutoff. It includes observed, awaiting, untracked and oversized files even when the page filter excludes some of those states. Whole-capture coverage and `--assess` cover the entire capture. The offline reader and desktop display both coverage totals.

Repeat `--evidence` with a second distinct label to require both labels in the same latest verified observation at the chosen cutoff. The filter applies before pagination and can accompany a profile. Paired filters use page schema 6. Profile reviews with a single label or state retain schema 5.

#### Count every occurrence matching an evidence filter

```sh
set -o pipefail
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --evidence certificate-pem --count-matches |
  dumbest-security from-occurrence-format-review evidence-matches
```

`--count-matches` reviews all saved observations at the pinned cutoff for one or two evidence labels. With `--profile`, the total covers the selected profile. The version 9 page gives the total matching occurrences, how many were header-only, and how many matches precede this page. Later pages keep the total when you reuse the filter, cutoff and count flag. The desktop shows the same total when it opens the page. Counting uses the catalog and can take longer than opening a regular page.

Use `export-occurrence-eligibility DB KEYS domain.synthetic SCAN` to supply the redacted scan and its per-occurrence read eligibility to an explicitly selected [PostgreSQL archive](postgres.md#review-archived-occurrence-formats-across-a-capture). Export archived observations separately. Paths, file-version tags and exact sizes stay in the local catalog.

#### Find file reads that need follow-up

```sh
set -o pipefail
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --read-gap any --profile unprofiled-file |
  dumbest-security from-occurrence-format-review read-gaps
```

Use `any` for all incomplete reads, or choose `awaiting-observation`, `above-read-limit`, `file-version-unavailable` or `prefix-only`. The selection uses the latest observation visible at `window.through`. For example, an oversized file appears under `above-read-limit` until a verified header is recorded. At a later cutoff it appears under `prefix-only`. It remains visible under `any` at both cutoffs.

The version 8 page records the count of header-only observations within the selected inventory profile or the whole capture. The offline query uses it to give `matching_occurrences` across that selection and lists the ordinal, profile and reason for each file on the page. Keep the same filter and cutoff when continuing with `window.next_after`. The page works with `--assess-all` and with workload references. Pipe it to `dumbest-security-desktop --occurrence-format-review` for the same filtered review.

Use the [pending-format workflow](#observe-pending-formats-from-the-original-scan-roots) to request a verified read. Add `--with-headers` to include eligible oversized files. A file without tracked version evidence needs a new scan with `--record-move-evidence`. Header-only evidence leaves credential assessment incomplete. Files outside the saved metadata capture are represented by its metadata coverage. [PostgreSQL review](postgres.md#review-archived-occurrence-formats-across-a-capture)

#### Replay and export specific observations

Use `occurrence-format-history` for a portable page of archived observations from one occurrence. Its `through` field pins the visible journal prefix. Pass the original `through` and the page's `next_after` as `after` to continue. For SQLCipher the source sequence and receipt are the same local sequence.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"ordinal":0}' |
  dumbest-security occurrence-format-history DB KEYS domain.synthetic SCAN |
  dumbest-security-desktop --occurrence-format-history

printf '%s\n' '{"schema_version":1,"selections":[{"ordinal":0,"source_sequence":2},{"ordinal":0,"source_sequence":5}]}' |
  dumbest-security export-occurrence-formats DB KEYS domain.synthetic SCAN --request |
  ds-pg-store put-occurrence-formats /ABS/SOCKET_DIR 55436 postgres 41
```

With `--request`, an ordinal alone selects the latest observation visible at `through`. An exact source sequence must belong to that occurrence and be visible at the same cutoff. The export can include multiple exact revisions of one occurrence. The positional `-- OCC ...` form selects the latest observation per occurrence. [PostgreSQL history and transfer](postgres.md#replay-and-transfer-an-occurrences-format-history)

To copy the full revision history of a capture, use the [paged PostgreSQL archive](postgres.md#archive-all-format-revisions-from-a-sqlcipher-capture).

#### Assess a credential rule across saved occurrences

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN |
  dumbest-security from-occurrence-format-review credential-coverage credential-pattern-uri-user-password
```

The sealed reader assesses one credential field, value kind or pattern per returned occurrence. **Observed** means the exact label was recorded. **No match** means the saved sample could be assessed by the selected rule and yielded no observation for it. **Unassessed** gives the reason, such as a missing observation, unavailable file version, header-only sample, unsupported format or an older detector version. A match describes a recorded syntax signal. Its validity and use require separate evidence.

For observations made with rule version 53 or later, **Encrypted content** identifies a whole sample with recognized age, Ansible Vault or encrypted PKCS#8 structure. It contributes to the unassessed count. [Coverage of encrypted formats and prefixes](file-profiles.md#check-coverage-of-a-credential-evidence-rule)

For SOPS observations from rule version 55 onward, the catalog records cleartext matches as **Observed**. A credential rule without a recorded match contributes to **Unassessed · Encrypted content**. Use `--evidence sops-document --count-matches` to count the detected documents, or pair that format with `credential-value-literal` in an [impact query](#trace-consumers-from-verified-occurrence-evidence) to select occurrences with both observations. [SOPS content detection](file-profiles.md#recognize-sops-documents-by-content)

`page_counts` covers the returned rows. `capture_coverage` retains the metadata-based counts for the whole capture, and `window` retains the filter, pagination cursor and observation cutoff. In the desktop, open the review page and choose a credential rule to see the same counts and reasons.

Add `--assess` to count the results of one rule across the entire saved capture.

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --assess credential-pattern-uri-user-password \
  --evidence credential-pattern-uri-user-password |
  dumbest-security from-occurrence-format-review credential-coverage credential-pattern-uri-user-password
```

`capture_assessment` contains whole-capture counts and a breakdown of the reasons for unassessed occurrences. The catalog assesses the latest verified observations at `window.through` and includes occurrences with missing observations. The same summary is available on each page, including empty results, when the rule and cutoff are held fixed. The filter selects only the page rows. This query reads archived evidence from the local catalog without reopening the scanned files. With `--assess`, the catalog emits review page version 3. The sealed reader and desktop also accept existing version 1 and 2 pages.

To see both sets of counts in the desktop, pipe the same review to `dumbest-security-desktop --occurrence-format-review`. The viewer opens with the assessed rule selected. You can choose a different rule to assess the displayed rows.

#### Assess all credential rules in one capture

```sh
set -o pipefail
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --assess-all --profile unprofiled-file |
  dumbest-security from-occurrence-format-review credential-survey
```

`--assess-all` evaluates the field, value and pattern rules against the same saved observations. Each rule has counts for observed, no match and unassessed occurrences, with the reasons for missing assessments. The current survey includes the two WireGuard key patterns. Saved nine-rule surveys replay their original assessments. The version 7 review includes one set for the whole capture and a second set for the selected inventory profile when supplied. The profile totals include all occurrences with that profile at the cutoff. The evidence filter and cursor select the page rows independently of either set of totals.

Use the same `--through` cutoff and profile to reproduce the survey on another page. The offline reader and desktop can also show the whole-capture and profile totals for an individual rule from that same survey. Keep using `--assess LABEL` when you only need one rule. [PostgreSQL review](postgres.md#review-archived-occurrence-formats-across-a-capture)

#### Trace consumers from verified occurrence evidence

Attach the [declared workload references](#store-portable-workload-references) to the saved scan. An occurrence can participate in this query before you assign it to an identity.

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --with-references --evidence cargo-registry-credentials --evidence credential-value-literal |
  dumbest-security from-occurrence-format-review impact cargo-registry-credentials credential-value-literal \
    --as-of EFFECTIVE_AT --known-at KNOWN_AT
```

The review page contains the declarations for its returned occurrence positions. The two cutoffs select the latest archived format observation for each position and the visible workload declaration batch in one catalog read transaction. Use `--through`, `--references-through` and `--after` with the same filter to continue. Cutoff zero represents the initial empty journal state. `--assess` can include the whole-capture credential-rule counts on the same page.

The impact query groups the workload numbers from active references to the matching occurrences on that page. It shows each supporting observation and declaration, including prefix-only observations, and counts rows with missing observations or observations recorded after `--known-at`. Supply RFC3339 dates and choose an effective date at or after capture completion. The knowledge date defaults to the effective date and bounds both observations and declarations. The start of a declared interval is inclusive and its end is exclusive. Choose an earlier format cutoff to query an earlier archived observation. Each workload number is local to the capture. Runtime consumption requires separate evidence.

The impact reader accepts a single label or two distinct labels. When it receives two, the selected observation must carry both. Its report includes `second_label` alongside `label`.

The desktop's occurrence format review displays the reference cutoff and opens archived declarations beside each occurrence's format evidence. Use the sealed CLI query to evaluate a particular effective and knowledge date.

#### Evaluate all declared consumers in a capture

```sh
dumbest-security capture-format-impact DB KEYS domain.synthetic SCAN \
  cargo-registry-credentials credential-value-literal \
  --as-of EFFECTIVE_AT --known-at KNOWN_AT
```

The encrypted catalog reads the entire visible declaration batch, up to 128 declarations, and the latest verified observation at the selected format cutoff for every referenced occurrence. The result deduplicates workload numbers and preserves the exact observations and active references that support them. The coverage counts apply to referenced occurrences. An absent declaration batch yields an empty result with its cutoff and receipt status. The query requires no asset identity.

Use the returned `through` and `references_through` as `--through` and `--references-through` to replay the same selection. The effective and knowledge dates apply as in the paged review, including when a selected observation is later than the knowledge date.

Add `--snapshot` and pipe to `dumbest-security from-capture-format-impact` to replay the report locally, or to `dumbest-security-desktop --capture-format-impact` to inspect the supporting occurrences and declarations. The bounded snapshot carries the query dates, both cutoffs, the declaration batch and typed evidence for the referenced positions.

With two labels the capture projection uses schema version 2. Each workload match requires both labels on one verified occurrence. The referenced occurrence totals still cover the entire declaration batch. Single-label projections retain version 1.

Add `--profile LABEL` to a capture, grouped capture or partition impact query to evaluate only referenced occurrences with that saved profile. The referenced occurrence totals and observation gaps apply to the selected profile. Version 3 snapshots retain the full declaration receipt and the referenced positions for validation. They include verified observations only for the selected profile. Use the same profile to reproduce the report with pinned observation and declaration cutoffs.

Use [`export-occurrence-formats`](postgres.md#capture-impact-from-archived-occurrence-formats) to submit selected archived observations to the optional PostgreSQL broker. Its impact query reopens the same projection in the offline CLI and desktop.

#### Trace workloads from SOPS recipient declarations

Filter the saved observations by a [SOPS recipient label](file-profiles.md#recognize-sops-documents-by-content) to find occurrences declaring that family. The impact query follows the workload declarations attached to those positions. For example, count saved occurrences with an age recipient and see the declared workloads for the same family.

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --evidence sops-age-recipient --count-matches |
  dumbest-security from-occurrence-format-review evidence-matches

dumbest-security capture-format-impact DB KEYS domain.synthetic SCAN \
  sops-age-recipient --as-of EFFECTIVE_AT --known-at KNOWN_AT
```

Keep the observation and reference cutoffs to replay the same result after the source files move. The desktop's format overview can filter a portable snapshot by recipient family. When comparing two captures with the same rule version, the format comparison reports recipient families observed earlier, later or at both times. Key identity, recipient thresholds and runtime decryption require separate evidence.

For workload changes, use `sops-document` as the sole evidence label in [a capture impact comparison](#compare-impact-across-two-captures). Each aligned workload row includes `sops_recipients`, with support on each side and the original ordinals of files declaring each family. The offline CLI and desktop use the same archived observations. An unavailable observation, a prefix or a detector that predates recipient detection leaves a missing family inconclusive. The comparison treats each family independently and carries only declaration evidence.

#### Evaluate impact across selected captures

```sh
dumbest-security capture-format-impact DB KEYS domain.synthetic PARTITION_A \
  cargo-registry-credentials credential-value-literal --as-of EFFECTIVE_AT \
  --scan PARTITION_B --scan PARTITION_C
```

Select up to 512 distinct captures from the same catalog. One read transaction pins the observation and reference receipt cutoffs for the entire selection. The result lists captures in the order supplied and counts complete captures, partial captures and captures without a visible reference receipt. Each row includes the capture's coverage, observation gaps, matching workload numbers and the verifying occurrence and observation positions. Workload numbers are scoped to their capture, including when a number repeats in a different partition.

Reuse the returned `through` and `references_through` values with the same captures and dates to replay the selection after later observations arrive. Add `--snapshot` and pipe the result to `dumbest-security from-capture-format-impact-set` for offline replay or to `dumbest-security-desktop --capture-format-impact-set` to browse the supporting occurrences and declarations. The desktop keeps the capture list and shows the coverage, dates, cutoffs and active workload references for the selected capture. Both readers validate the grouped projection before deriving impact. If the projection exceeds 8 MiB, use smaller selections or the compact group report. [PostgreSQL grouped impact](postgres.md#evaluate-impact-across-stored-captures)

#### Evaluate impact for a saved partition page

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --impact-page 2 -- \
    json-object credential-value-literal --as-of EFFECTIVE_AT --profile unprofiled-file
```

Supply the original plan, prefix and capture mode. The catalog checks the binding for the complete plan, uses its saved profile registry and verifies the saved scopes for the selected page before evaluating its declared consumers. Page positions start at 1. For a plan bound as a single page, omit `--plan-stream` and select `--impact-page 1`. An empty page or a missing or conflicting capture causes refusal. Use `--review` to locate the gap.

The report uses the same dates, labels and shared observation and declaration cutoffs as `capture-format-impact`. Add `--snapshot` on an anonymous output pipe to open a multi-partition page with the grouped CLI or desktop reader above. A page with one partition uses the single-capture impact reader. Incomplete saved metadata or an incomplete plan listing returns status 2 and still emits the impact result for the confirmed scopes. The query works after moving the source directories and leaves the catalog unchanged.

#### Summarize impact across a saved partition plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --impact-all -- \
    json-object credential-value-literal --as-of EFFECTIVE_AT --profile unprofiled-file
```

The summary checks the original plan binding and the saved scopes. It pins the scan, observation and declaration journals in one catalog read transaction. Pass `--scans-through` before `--impact-all` or `--impact-page` and use the returned `through` and `references_through` with the corresponding query flags to replay those journal prefixes. Each page reports the global positions of affected partitions and counts for workload matches, referenced occurrences and gaps in their observations. Workload numbers belong to each capture, so the same number in two captures can contribute two matches.

Missing or conflicting capture positions remain visible and contribute no impact counts. Incomplete metadata and partial plan listings also make the response partial. Exit status 2 keeps the summary available. A capture without visible declarations is counted separately, and zero matches do not establish absence. Use `--impact-page` for detailed observations or portable desktop snapshots.

#### Find recorded evidence across a saved partition plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --evidence-all -- \
    json-object credential-value-literal --profile unprofiled-file
```

Supply the original plan, prefix and capture mode. Select one supported evidence label or two distinct labels that must appear on the same recorded occurrence. The catalog pins the saved captures at `scans_through` and selects the latest observation visible at `through`. Reuse `--scans-through` before the mode and `--through` after the evidence labels to repeat the selection. The summary includes matching partitions and occurrence counts, whether or not a workload declaration exists. Each match reports how many of its occurrences came from prefix reads.

Each page also reports the coverage of its verified captures, including pending, oversized, untracked and prefix-only observations. Any of these coverage gaps, an incomplete listing or a missing, conflicting or incomplete capture yields exit status 2 with the summary. Zero matches describe the selected observations at the cutoff. The report works after the source moves and contains no source paths, samples or credential values.

Add `--profile LABEL` after the evidence labels to count only files with that saved inventory profile. The summary and each page include `profile_coverage` alongside whole-capture coverage. With this filter, the content gaps that affect exit status are those within the selected profile. Missing captures, conflicts and incomplete metadata still affect exit status because they can leave files of the selected profile unaccounted for.

#### Assess credential rules across a saved partition plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --credential-survey-all --profile unprofiled-file
```

Supply the original plan, prefix and capture mode. The report evaluates the same [rules as a single capture survey](#assess-all-credential-rules-in-one-capture). The whole plan and each plan page show how many recorded occurrences matched each rule, had no match or remained unassessed. Unassessed counts include reasons such as pending reads, opaque samples or a rule unavailable in an archived observation.

The report keeps missing captures, conflicts and incomplete metadata alongside the assessments. Use `--profile LABEL` to include counts for that profile as well as overall counts. Exit status 2 reports any of those gaps or an unassessed result within the selected profile, or across all profiles when none was selected. Counts apply to recorded occurrences and their visible observations. Pass the original `--scans-through` before the mode and `--through` after it to replay a report.

Open a page of the survey in the desktop over an anonymous pipe.

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --credential-survey-page 2 --profile unprofiled-file |
  dumbest-security-desktop --partition-credential-survey
```

Select a rule to inspect its unassessed reasons and open **Partition coverage gaps** to find missing or incomplete captures. A supplied profile can be switched with **All profiles** in the window. Keep both displayed cutoffs when exporting a different page from the same plan.

#### Review matches in a saved partition

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --scans-through SCAN_SEQUENCE \
    --evidence-partition 3 -- json-object credential-value-literal \
    --profile unprofiled-file --count-matches --through OBSERVATION_SEQUENCE --with-references |
  dumbest-security-desktop --occurrence-format-review
```

Use the partition position and both cutoffs from `--evidence-all`. Put `--scans-through` before `--evidence-partition` and `--through` after the evidence labels. Positions are global within a bound stream and start at 1 for a separately bound page. The command authenticates the complete plan and verifies the selected capture's scope and registry. A selected capture must be visible at the scan cutoff and have the expected scope. A confirmed partition can be reviewed when another partition is missing.

The anonymous output pipe carries the existing occurrence review page. Each matching row includes its original ordinal, verified observation sequence and redacted labels. With `--with-references` the page also includes visible workload declarations for those rows. To continue, pass `window.next_after` to `--after` with the same labels and `--through` value. If declarations were included, pin their cutoff using `--references-through` and the previous page's `workload_references.through`. The review reports incomplete metadata or an incomplete plan listing with exit status 2 and still emits the page.

Reuse the summary's profile if present. `--count-matches` adds the selected partition's total and header-only count to every page. The desktop displays both, and `from-occurrence-format-review evidence-matches` reopens the totals offline.

#### Locate matching files in a saved partition

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --scans-through SCAN_SEQUENCE \
    --locate-evidence-partition 3 -- json-object credential-value-literal \
    --profile unprofiled-file --through OBSERVATION_SEQUENCE
```

Use the partition position, evidence filter and cutoffs from `--evidence-all`. Repeat the original plan, capture mode and registry. The command authenticates the plan and checks the selected capture before rechecking the file metadata in that partition. It leaves the catalog unchanged and emits any paths only to a terminal. An unbound plan or a capture missing at the scan cutoff is refused. A missing capture elsewhere in the plan does not prevent lookup in a confirmed partition.

The result includes the partition position, scan cutoff, plan listing completeness and the same evidence window and match statuses as [`locate-occurrences`](#locate-occurrences-by-archived-evidence). Keep both cutoffs and the filter when continuing with `--after`. `--include-location-only` also reports files at recorded locations when their original versions cannot be verified. Exit status 2 also covers an incomplete plan listing or partial capture. The archived observation always belongs to the recorded occurrence.

#### Find incomplete reads across a saved partition plan

```sh
set -o pipefail
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --read-gap-all -- any
```

Supply the original plan, prefix and capture mode. Use `any` for all incomplete reads, or choose `awaiting-observation`, `above-read-limit`, `file-version-unavailable` or `prefix-only`. The summary gives the coverage totals for verified captures and the global positions and match counts for affected partitions. Missing or conflicting partition positions are reported separately. Status 2 means that the plan has incomplete metadata or content coverage. The summary describes the saved captures even after the source directories move.

The summary pins the scan and observation journals together. Reuse `scans_through` to keep the original set of saved partitions and `through` to keep the original observations. A partition saved later remains missing at the earlier scan cutoff.

```sh
set -o pipefail
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --scans-through SCAN_SEQUENCE \
    --read-gap-partition 3 -- any --through OBSERVATION_SEQUENCE |
  dumbest-security from-occurrence-format-review read-gaps
```

The detail command returns the [version 8 occurrence review](#find-file-reads-that-need-follow-up) for that partition. It supports the same continuation and workload receipt options as `--evidence-partition`. Use `dumbest-security-desktop --occurrence-format-review` on the same anonymous pipe to inspect the file positions and their recorded reasons.

Both incomplete-read commands accept `--profile LABEL` after the reason. The summary retains the overall coverage and reports the selected profile's coverage separately. Its matching partitions include only occurrences from the selected profile. Reuse that profile in the detail command to get the same scope.

For the desktop, send one validated plan page over an anonymous pipe.

~~~sh
set -o pipefail
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --read-gap-snapshot 2 -- any |
  dumbest-security-desktop --partition-read-gaps
~~~

The desktop filters the supplied page locally by read gap, partial metadata coverage, missing capture or scope conflict. Select a partition to see its original capture and read counts. Set `--profile LABEL` to use that profile in the filters and show its counts alongside the whole capture. The snapshot reports both journal cutoffs. Repeat them with `--scans-through` before the mode and `--through` after the reason to open another page or inspect a partition with `--read-gap-partition`. Exit status 2 reports incomplete coverage on the requested page or an incomplete plan listing.

#### Locate files with incomplete reads in a saved partition

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --scans-through SCAN_SEQUENCE \
    --locate-read-gap-partition 3 -- awaiting-observation --through OBSERVATION_SEQUENCE
```

Repeat the original plan, capture mode and registry. The command authenticates the binding and checks the selected partition before [locating its matching occurrences](#locate-occurrences-with-incomplete-reads) in the terminal. To continue, pass both cutoffs and `--after` from `read_gaps.window.next_after`. The archived reason stays pinned, and each invocation checks current metadata within that partition. Exit status 2 reports an unresolved selection or incomplete metadata or plan listing. The location check leaves pending reads and recorded observations in the catalog.

#### Compare impact across two captures

Pipe two compact capture impact projections and one workload alignment to the sealed reader. Select the same label or pair of labels for both captures and order them by completion time. The later effective date may equal the earlier one. Each capture retains its own knowledge date, observation cutoff and reference cutoff. Use the cutoffs printed by each query to replay the same comparison.

```sh
set -o pipefail
{
  dumbest-security capture-format-impact DB KEYS domain.synthetic EARLIER_SCAN \
    credential-value-literal --as-of EARLIER_AT --snapshot
  dumbest-security capture-format-impact DB KEYS domain.synthetic LATER_SCAN \
    credential-value-literal --as-of LATER_AT --snapshot
  printf '%s\n' '{"workloads":[{"earlier":7,"later":12}]}'
} | dumbest-security compare-capture-format-impact
```

The operator supplies one-to-one pairs of workloads with declarations visible at the respective knowledge dates. Pair workload numbers explicitly even when they are equal. The report lists workloads outside the alignment individually. Each paired row shows the active references, the observations available by the knowledge date and the counts of ended and not-yet-effective references.

A match on both sides records evidence of both workload references. Where only one side matches, the opposite side needs no active reference or assessed observations without a match before the reader reports a one-sided result. Missing, later and unassessed observations leave the result inconclusive. Differing detector versions also make a change inconclusive when it depends on an active sample without a match. The result describes recorded support for declared references. Runtime use, identity continuity and credential removal require independent evidence.

With a pair of labels, both must appear in one target observation. When an absent label is unassessable on that observation, the reader reports the assessment limit. Paired comparisons use schema version 2 and preserve both labels when stored or replayed.

Use the same comparison with two projections from the [PostgreSQL broker](postgres.md#capture-impact-from-archived-occurrence-formats), or one from each backend, when the caller can establish the alignment. Add `--snapshot` and pipe the comparison to `dumbest-security from-capture-format-impact-comparison` or `dumbest-security-desktop --capture-format-impact-comparison`. The comparison contains the supplied redacted views and alignment. The sealed readers revalidate both endpoints and recompute the report locally.

When both captures are in the same encrypted catalog, request the complete comparison in one read transaction.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"label":"credential-value-literal","earlier":{"run":"before","as_of":"2099-06-03T00:00:00Z"},"later":{"run":"after","as_of":"2099-06-04T00:00:00Z"},"alignment":{"workloads":[{"earlier":7,"later":12}]}}' |
  dumbest-security compare-capture-format-impact --catalog DB KEYS domain.synthetic
~~~

The request uses two distinct saved runs and applies `label` and an optional `second_label` to both. Each endpoint can set its own **known_at**, which defaults to its **as_of**. The catalog pins one observation sequence and one reference sequence for both captures. Include **through** and **references_through** from the report to replay those prefixes after later writes. An alignment can name up to 128 distinct pairs. Each named workload must have a declaration visible at that endpoint's knowledge date and reference cutoff. Add **--snapshot** for the same portable output as the three-record workflow. [PostgreSQL comparison](postgres.md#compare-capture-impact-with-shared-cutoffs)

Set `"profile":"dotenv"` in the shared request to compare only declarations for that saved profile. When comparing two exported snapshots, both must use the same profile. A workload outside the selected profile cannot participate in an alignment. The comparison and its archive retain the scope in schema version 3.

#### Archive a capture impact comparison

Save a completed comparison under a separate archive ID in a format 32 catalog. The archive retains the producer's capture IDs, positions, dates, cutoffs and workload alignment. The CLI and desktop recalculate the view from that saved evidence. The archived IDs refer to the original producer, including when you transfer a comparison between catalogs.

~~~sh
set -o pipefail
printf '%s\n' "$comparison_request" |
  dumbest-security compare-capture-format-impact --catalog DB KEYS domain.synthetic --snapshot |
  dumbest-security put-capture-format-impact-comparison DB KEYS domain.synthetic review-1

dumbest-security list-capture-format-impact-comparisons DB KEYS domain.synthetic
dumbest-security get-capture-format-impact-comparison DB KEYS domain.synthetic review-1 |
  dumbest-security from-capture-format-impact-comparison
~~~

Set `comparison_request` to the JSON request above. Identical retries succeed. An archive ID with different evidence causes refusal. Each listing returns at most 16 summaries with the evidence label, both capture sequences and cutoffs, and the number of aligned workloads. Pass **next_after** as the final argument to continue. Pipe the saved comparison to `dumbest-security-desktop --capture-format-impact-comparison` for the desktop view. [PostgreSQL archive](postgres.md#archive-a-capture-impact-comparison)

### Observe pending formats from the original scan roots

```sh
dumbest-security observe-pending-formats DB KEYS domain.synthetic SCAN OBSERVED_AT FORMAT_RUN_PREFIX \
  --limit 16 -- ./synthetic-root
```

Repeat the original roots and recursion policy. Use `--no-recursive` if the capture did. By default, the command selects up to 64 pending occurrences in original ordinal order, reacquires their versions in a metadata-only pass and submits the resolved files to one isolated content worker. The worker applies the same verified 8,192-byte limit per file. The successful reports commit together with IDs of the form `FORMAT_RUN_PREFIX-00000` using each occurrence's original ordinal.

An `unresolved` entry stays pending and carries a `reason` based on the current metadata pass.

| Reason | Evidence |
| --- | --- |
| `location_not_observed` | No candidate matched the recorded location. A budget limit, an inaccessible path, a moved file or a change in file type can produce this result. |
| `capture_epoch_mismatch` | The location was observed, but the current boot could not be matched to the saved capture's boot. |
| `version_evidence_unavailable` | The location was observed in the same boot, but the metadata required to check its version was unavailable. |
| `version_mismatch` | The current candidate's metadata differed from the saved version. This is a metadata comparison. |

The `metadata_complete` field describes the current metadata pass, or is null when there were no pending occurrences at the requested position. Pass `next_after` to `--after` to continue with the remaining pending entries. A request without `--after` starts with the earliest pending occurrence again. Use `--max-entries` to adjust the metadata pass budget. Public receipts carry opaque occurrence and report IDs, statuses, reasons and coverage. The private matcher frame stays on the local host.

An incomplete metadata pass or an unresolved occurrence returns exit status 2 in either mode and still emits the observation receipt. A page may also provide a continuation cursor.

Use `--profile LABEL` to select pending occurrences with a particular profile from the saved capture. For example, `--profile unprofiled-file` selects files for which the saved filename registry supplied no profile. The metadata pass still checks the original roots. Only matching occurrences receive approval for content reads, including when `--all` or `--with-headers` is set. The receipt includes the selected profile. Repeat that flag with a continuation cursor to keep the same selection.

#### Process all pending occurrences in one pass

```sh
dumbest-security observe-pending-formats DB KEYS domain.synthetic SCAN OBSERVED_AT FORMAT_RUN_PREFIX \
  --all --limit 16 -- ./synthetic-root
```

`--all` selects the remaining tracked, in-limit occurrences in the capture and reacquires them with one metadata pass. `--limit` sets the number of occurrences per batch. Each batch checks the recorded versions in a fresh isolated worker and commits in its own transaction. The response includes its overall `status`, the receipts from processed batches and `processed_batches`. `metadata_complete` and `unresolved` receipts retain their per-capture meaning.

A refused batch or a `SIGINT` or `SIGTERM` interruption returns exit status 2. A signal stops new batches and lets an active catalog write finish. Earlier confirmed batches stay committed. When processing stops early or leaves unresolved occurrences, `resume_after` records the last confirmed ordinal before the first unresolved occurrence or the interruption, falling back to the supplied `--after`. Use that value with `--after` when present. A null cursor lets a retry start with the earliest pending occurrence. The catalog skips reports already committed, including those after an unresolved occurrence.

### Capture and observe formats in one command

```sh
dumbest-security capture-formats DB KEYS domain.synthetic SCAN FORMAT_RUN_PREFIX \
  --limit 16 -- ./synthetic-root
```

The command saves the metadata capture in the encrypted SQLite catalog before starting any content worker. A fresh capture uses profile registry 7 by default, which includes regular files with no filename match. Use `--profile-registry VERSION` to choose another supported revision. The launcher reuses its first metadata walk to select files for independent, verified batches. `--limit` sets the batch size. The command records observations using the local UTC clock. Use [`--with-headers`](#observe-headers-in-larger-files) to include files above the whole-file read limit.

If the output pipe closes before the receipt is delivered, `capture-formats` exits with status 1 and reports `output_failed` on stderr. The saved capture and successfully committed observation batches remain in the catalog. Retry with the same scan ID, roots and policy to resume from that state.

The metadata pass visits up to 10,000 entries by default, including directories. Use `--max-entries N` to budget for a larger tree. The saved projection allows up to 19,999 distinct candidate files. A scan interrupted by either budget records partial coverage and can still supply observations for the files it captured.

With `--profile LABEL`, the catalog still saves the full metadata capture and limits the content pass to occurrences with that saved profile. The capture coverage describes the original scope. The observation receipt describes the selected profile. The same capture can be used to observe other profiles on a later pass.

The [temporary directory watch](watch.md#record-and-observe-file-versions) can apply the same verified observation workflow to each stable saved update.

The JSON receipt includes `capture.coverage`, `capture.reused` and the multi-batch `observation` receipt. The same scan ID resumes a saved capture using its original roots, recursion policy and registry. The original coverage and occurrence order stay fixed, and files added later require a new scan ID. The catalog skips committed observations. Use `--after` to start after a confirmed ordinal from that capture. If a batch fails because a report ID is already in use, choose a new format run prefix to resume the same scan.

#### Capture or resume a partition

Select one entry from a local `scan-partitions` result and pass it instead of positional targets. Use a separate capture ID and format run prefix for each partition.

```sh
dumbest-security capture-formats DB KEYS domain.synthetic SCAN FORMAT_RUN_PREFIX \
  --partition-json "$partition"
dumbest-security observe-pending-formats DB KEYS domain.synthetic SCAN OBSERVED_AT RESUME_PREFIX \
  --all --partition-json "$partition"
```

Use the same partition entry to resume a capture saved with `capture-formats` or with `scan --record-move-evidence --save`. For a file batch, the capture binds to the exact selected files. Reacquisition compares their recorded versions and leaves a replaced file unresolved if it has become a directory. The capture records its individual coverage, and observations feed the same declared workload impact query as other captures. For older captures stored with a shallow scope, resume using their original targets with `--no-recursive`.

Exit status 2 covers incomplete metadata coverage, unresolved pending occurrences, a refusal after saving the capture or an interruption. Re-run the command with the same scan ID to recover its state after an interruption. Use the capture review to see entries outside the verified read limit or without the required file-version evidence.

#### Capture a partition plan as a batch

```sh
dumbest-security scan-partitions -- ./synthetic-root |
  dumbest-security capture-partitions DB KEYS domain.synthetic lab --until 1
```

Send the same plan over an anonymous pipe to resume batch `lab`, omitting `--until` or setting it to a later position. Keep the original plan private if you need to replay it after the directory changes. Plans may contain up to 512 disjoint partitions of one directory. Keep both catalog directories outside the selected scopes. Use a unique prefix of up to 45 characters for each batch.

For a tree whose first-level partitions exceed the capture budgets, ask the planner to split below that level.

```sh
dumbest-security scan-partitions --split-depth 2 -- ./synthetic-root |
  dumbest-security capture-partitions DB KEYS domain.synthetic lab-deeper
```

The planner groups regular files at the inspected levels by parent and assigns one recursive partition to each eligible directory at the chosen depth. `--split-depth 1` is the default one-level plan. Deeper plans carry their root and depth in schema 2 so the batch reader can check that each target is within the root, that no targets repeat and that no recursive selection can contain another. A changed or unconfirmed branch makes the listing partial and removes the affected selections. A deeper single plan that exceeds 512 partitions also reports a partial listing. For a wider frontier, [produce bounded pages from one listing](#capture-pages-from-a-wide-partition-plan).

The encrypted catalog binds the prefix to the ordered plan, the profile registry version and the header policy before any captures are written. The default stores a keyed binding. An explicit [metadata archive](#keep-a-metadata-plan-in-the-encrypted-catalog) also retains the plan itself. A retry of that prefix with different inputs is refused. The catalog copy preserves this binding. Each partition has its own scan, such as `lab-scan-00001`. The command processes them in order and skips observations already committed to those scans. These scan IDs can be selected in the [grouped impact query](#evaluate-impact-across-selected-captures).

An existing binding supplies its authenticated registry version when `--profile-registry` is omitted. New bindings use the current registry unless you select another supported version. An explicit version must match the existing binding for a resume, read or observation pass.

On resume, each selected page checks saved scopes, the profile registry and format coverage in read-only catalog workers after the plan binding is verified. A capture with no eligible pending reads under the selected header policy can be reused directly from the catalog, including after its source directory has moved. Its receipt sets `reused_without_source_access` and retains the original coverage. The confined capture path handles new captures and pending reads. A saved scope conflict stops the page.

The receipt reports the plan's listing coverage and each scan's candidate count. The observation counts describe work recorded or left unresolved in this invocation. Each partition's `unresolved_reasons` object counts the [metadata reasons](#observe-pending-formats-from-the-original-scan-roots) for its unresolved entries. The `format_coverage` counts come from the saved journal at the shared `format_coverage_through` cutoff. They include observations retained from previous invocations. `prefix_observed` counts the observed candidates read only up to the header limit. A null coverage cutoff means no catalog coverage was available for the receipt.

Exit status 2 means execution stopped before the end of the plan or metadata or content coverage is incomplete. A header observation contributes format evidence and leaves the rest of the file unread, so the receipt reports partial content coverage. Per-partition limits still apply. If a metadata scope exceeds those limits, split it further and capture it under a new batch prefix. Catalogs through format 43 need a verified local copy to use the batch command.

#### Save and resume metadata-only batches

```sh
umask 077
dumbest-security scan-partitions -- ./synthetic-root > ./private-plan.json
cat ./private-plan.json |
  dumbest-security capture-partitions DB KEYS domain.synthetic lab-metadata \
    --metadata-only --until 1
```

Keep the original plan in a private local directory. Send it again over an anonymous pipe with the same prefix and `--metadata-only`, omitting `--until` or supplying a later position. The catalog binds the mode along with the plan and registry, so this prefix cannot be used for a content capture. The mode cannot be combined with `--with-headers`.

For an authorized local inventory, replace `domain.synthetic` with the domain used by the catalog, such as `domain.local`. The metadata workers receive partition entries on an anonymous pipe. `--metadata-only --review` reopens the plan binding and reports the saved, missing, conflicting and partial captures at the selected scan cutoff. For a local inventory domain the format coverage and format cutoff fields are null. Format observation and format review commands require the synthetic domain.

The batch saves tracked file versions under the ordinary metadata confinement. At each page it checks saved scopes and the profile registry in one read-only catalog transaction. Matching captures are reused even after their source directories move. If the catalog check fails, the page stops with `catalog_check_refused`. Exit status 0 describes complete requested metadata coverage. The per-partition `observation_status` is `not_requested`, and `format_coverage` and `content_complete` describe any evidence already saved at the reported journal cutoff. These fields can show readings still pending after the metadata batch completes.

Use [`observe-pending-formats`](#observe-pending-formats-from-the-original-scan-roots) with the individual scan ID and its original partition entry to request a later content pass for synthetic data. Each new observation still requires approval against the recorded file version.

#### Capture pages from a wide partition plan

`--page-size N` accepts 1 to 512 partitions per page. The planner verifies one listing and writes one schema 3 plan per line. All pages carry the same listing coverage and `page.total_partitions` counts the selections retained across the stream. `page.index` starts at 1 and `page.size` is the requested maximum. An empty listing has one page. The usual entry, path and time limits still apply.

```sh
umask 077
dumbest-security scan-partitions --split-depth 2 --page-size 128 -- ./synthetic-root \
  > ./private-work/wide-plan.ndjson

jq -ce 'select(.page.index == 2)' ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-page-00002
```

Keep the path-bearing stream in a private local directory. Use pages from the same successful or partial listing, as indicated by planner exit status 0 or 2. Pass one page over the anonymous pipe per invocation and use a distinct prefix for each page. To resume, reuse its original page and prefix. The receipt includes `plan_page`, and partition numbers within it start at 1. Check the listing coverage and every page receipt to evaluate coverage of the planned selection.

Use `--exclude-child NAME` to omit an exact immediate child of the selected directory. Repeat the flag for multiple entries. Names are literal and may be supplied in single plans, paged plans, refined plans and aggregate summaries. An encountered exclusion is counted as `operator_excluded` and makes the listing partial. To inventory a directory that contains its own catalog and key directories, place both under an excluded child. The capture still checks that every retained selection is disjoint from both directories.

#### Capture or resume a whole plan stream

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --until-page 2
```

Send the complete original NDJSON stream over an anonymous pipe even when stopping at a page boundary. This mode checks the page order, shared listing details and disjoint selections across all pages before binding the entire stream to one prefix. It accepts up to 4,096 pages, 99,999 partitions and 34 MiB of NDJSON within the planner's path budget. A changed, missing or overlapping page is refused before any capture is started.

Omit `--until-page` to resume the whole stream. Scan numbers are global to the stream, so the first scan is `wide-capture-scan-00001` and numbering continues across pages. Each page receipt shows its first partition number, saved and reused counts, metadata and content completeness, and its own format observation cutoff. `--until` remains the partition limit for single-page captures. Use `--metadata-only` to save tracked versions for a separately requested later observation.

To work on a page range, add `--from-page 3 --until-page 5`. Both page numbers are inclusive. Omit `--until-page` to continue from the selected start through the final page. The command still authenticates the complete original stream. It checks saved captures and opens sources only within the selected range. Earlier and later captures keep their original global positions. The receipt includes `page_window` and `selected_partitions` when `--from-page` is supplied. A range that covers fewer than all plan pages reports `page_limit` and exit status 2 when the selected work finishes.

For `--metadata-only`, use `--metadata-max-seconds N` to give the selected partitions one budget of 1 to 3,600 seconds after plan authentication. The launcher checks the deadline before starting each partition and lets a partition already underway finish. An expired budget returns status `deadline` and exit status 2. The receipt gives the next unprocessed position in `resume_partition`. Stream receipts also retain `resume_page` for page-level replay.

To resume at an exact position, send the original plan with the same catalog domain and prefix. Add `--from-partition N` using the value in `resume_partition`. You can also add `--until-partition N` to stop at a specific position. Both bounds are inclusive and use the plan's original scan numbering. This works for single plans and whole streams. The launcher authenticates the entire original plan and checks only the selected captures. It reuses any matching saved capture within the range without opening its source.

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.local wide-capture \
    --plan-stream --metadata-only --from-partition 33 --until-partition 96
```

An exact range reports `partition_window` and `selected_partitions`. A bounded range with more positions ahead returns the next position in `resume_partition`. In a stream, each included page reports its selected positions separately from its original size. Use `--review` with the full plan to check coverage across earlier and later ranges. Exact range flags are available for metadata capture and are used independently of `--until`, `--from-page` and `--until-page`.

A capture refusal reports the global `refused_partition` and a typed `capture_failure` in the affected page receipt. Single-plan receipts carry these fields directly. The reason distinguishes a saved scope conflict, a refused catalog check and worker failures. A worker that exits with an error reports its exit code. A worker terminated by a signal reports the signal number. The receipt contains neither source paths nor worker error text.

#### Keep a metadata plan in the encrypted catalog

With catalog format 53, add `--metadata-only --archive-plan` to retain the supplied plan in SQLCipher as part of the batch binding. You can pipe the planner output directly into the capture so the only persistent copy of the plan is in the encrypted catalog.

```sh
set -o pipefail
dumbest-security scan-partitions --page-size 128 -- ./authorized-scope |
  dumbest-security capture-partitions DB KEYS domain.local workstation \
    --plan-stream --metadata-only --archive-plan --metadata-max-seconds 30

dumbest-security capture-partitions DB KEYS domain.local workstation \
  --plan-stream --metadata-only --archived-plan --from-partition 33
```

Use the returned `resume_partition` as the start of the next range. The second command reopens the plan by prefix and takes no stdin. Keep `--plan-stream` for archived streams and omit it for archived single plans. Add `--review` in place of the range to check the full saved coverage. Both commands authenticate the archived plan against the original registry, capture mode and keyed binding. The worker passes the checked plan to the local launcher over an anonymous pipe. User-facing receipts contain only coverage and partition positions.

An existing metadata binding can acquire an archive by resupplying the original plan with `--archive-plan`. For an older catalog, first make a verified format 53 copy. Verified copies also preserve existing archives. The archive is immutable and contains the exact source paths, so the catalog and its copies need the same local protection as the original inventory.

The archive and any new binding commit together. After a writer interruption, use `verify` to check the catalog. If a rollback journal remains, follow the [recovery procedure](#encrypted-local-history) and work from the verified copy. Use `--archived-plan --review` to see which captures committed. If the archive itself was rolled back, supply the plan again with `--archive-plan`.

#### Review a saved partition plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --metadata-only --review
```

Supply the original plan, prefix and capture mode. Review accepts a single plan page or a complete stream and reads the existing SQLCipher catalog with its bound registry version. The query also works after the sources move. It leaves the catalog unchanged and reports partition positions and coverage without returning source paths. Review covers the entire supplied plan.

Each page lists the global positions of missing partitions, conflicting scopes and saved partitions with incomplete metadata or content coverage. All pages use the same reported `scans_through` and `through` cutoffs. Pass `--scans-through SCAN_SEQUENCE --through OBSERVATION_SEQUENCE` with `--review` to replay the review after later captures and observations arrive. Exit status 0 means the saved coverage meets the original capture mode. Status 2 indicates a coverage gap, and status 1 indicates that the plan or catalog could not be verified.

For `--metadata-only --review`, add `--metadata-details` to see why coverage was partial. `listing_skips` counts exclusions recorded when the plan was made. `metadata_gap_reasons` counts the saved partitions affected by each reason and the sum of their recorded skips. Each page includes the global positions, candidate counts and reasons for its incomplete captures. `saved_candidates` sums file occurrences from the matching saved captures at the selected scan cutoff. Missing and conflicting partitions retain their own positions. These details contain no paths or file contents.

An incomplete capture's `stopped_by` identifies its first interruption, limit or scope change when the scan recorded one. The desktop metadata page displays the same reason. Skipping individual entries may leave a partial capture without a scan stop.

The `version_tracking` section counts saved captures with version diagnostics, their recorded file versions, and their untracked occurrences by reason. The reasons distinguish multiple hard links, unavailable or inconsistent version attributes, and interruption during the final version check. They describe retained occurrences at capture time. Earlier captures may have readiness totals without a saved reason breakdown. The desktop metadata page shows the breakdown for the selected partition when available.

`filename_profiles` counts the recorded inventory profiles for those same occurrences across the plan and within each page. The counts sum to `saved_candidates`, including `unprofiled-file` when the saved registry tracked unmatched files. Profile labels reflect recorded metadata rules. Format confirmation requires separate content evidence.

#### Summarize file read readiness across a saved plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.local wide-capture \
    --plan-stream --metadata-only --review --readiness-summary --all-profiles |
  dumbest-security-desktop --partition-readiness-summary
```

The summary reports the whole plan at one scan cutoff. Each page keeps its original partition range and counts for complete, partial, missing and conflicting captures. The readiness counts distinguish tracked files recorded within the 8,192-byte whole-file limit, tracked files above it, and files without a recorded version.

With `--all-profiles`, the version 2 report adds a `profiles` map for the entire plan and each page. The desktop lets you switch between the recorded filename profiles and find the pages with matching files. Omitted labels have zero matches at the selected scope and cutoff. Use `--profile LABEL` for one selected profile alongside the overall counts, or omit both flags for the overall counts. These two forms use the version 1 format. Use the page numbers with [the saved metadata page review](#open-a-saved-metadata-page-in-the-desktop) to identify particular partitions and occurrences.

Use the original plan, prefix and capture domain. Pass `--scans-through SCAN_SEQUENCE` to reproduce an earlier summary. Omit `--plan-stream` for a single-page plan. Pipe the output through `cat` to inspect the JSON locally. Exit status 2 accompanies a valid summary when listing or capture coverage is partial.

The query authenticates the saved plan and reads metadata from SQLCipher. Readiness describes stored sizes and version tracking at capture time. Current file versions and contents require their own checks.

#### Open a saved metadata page in the desktop

Use the original authenticated plan and capture prefix. The page number selects one plan page, and the partition numbers in the view retain their positions across the whole plan. Use page 1 for a single plan. Pass `--scans-through SCAN_SEQUENCE` to reopen the same catalog cutoff.

```sh
review=$(mktemp ./private-work/metadata-review.XXXXXX)
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.local wide-capture \
    --plan-stream --metadata-only --review --metadata-page 2 |
  cat > "$review"

cat "$review" | dumbest-security-desktop --partition-review
```

The CLI returns status 2 with a valid snapshot when the plan listing or the selected page has a coverage gap. The desktop distinguishes missing captures, scope conflicts and partial metadata coverage. Select a partition to inspect its counts or filter the page by a recorded skip reason. The snapshot contains no paths and the source files may have moved after capture.

Add `--readiness` to include counts of tracked files within the 8,192-byte whole-file limit, tracked files above it and files without a recorded version. Add `--profile certificate` or another saved filename profile to see its counts alongside the overall counts. Use the desktop filter **Tracked within read limit** to find partitions with candidates of the selected profile, or candidates across all profiles when the flag is omitted. Readiness is derived from saved versions and sizes. Files may have changed since capture, and any subsequent content read has its own approval and verification.

The version 2 snapshot includes one readiness row for each matching saved partition, at the same scan cutoff as the coverage. Missing captures and scope conflicts keep their existing status. The command keeps its metadata coverage exit status. Both the CLI and the desktop continue to use existing version 1 pages when readiness is omitted.

#### List the saved occurrences behind a partition's readiness counts

Select a saved partition by its global position within the requested page. The view lists its occurrence ordinals, saved filename profiles and readiness classes. Use `--profile` and `--readiness-class` together or independently to narrow the selection.

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.local wide-capture \
    --plan-stream --metadata-only --review --metadata-page 2 --readiness \
    --occurrences 41 --profile certificate --readiness-class within-read-limit |
  dumbest-security-desktop --partition-review
```

Pipe the command into `cat` to read the JSON snapshot locally. Each result contains up to 64 matches in ordinal order and the full count for its filters. Use `occurrences.next_after` with `--after` and the original `--scans-through`, page, partition and filters to continue. A missing capture, conflicting scope or partition outside the chosen page is refused. The existing metadata coverage exit status applies to successful projections.

Catalog format 51 stores a reason at each untracked occurrence in new captures. Use `--readiness-class untracked` to read the recorded reasons in a version 4 snapshot or in the desktop. Multiple hard links, unavailable version attributes and interrupted verification each have their own label. Older captures replay as version 3, including after an encrypted copy to format 51. The desktop opens the selected partition and shows the occurrence IDs. The readiness detail describes the saved capture and omits paths.

With catalog format 52, new captures can group hard-linked names that were verified as the same filesystem object. The group is scoped to one saved scan, with the lowest ordinal as its label and a count of the captured names. Version 5 occurrence pages show the group beside each visible member. A page may show only some members when using a filter or cursor. A file with one observed name can still have multiple hard links. Content reads require a separately recorded version of a single-link file.

##### Locate the selected page of occurrences in a terminal

Add `--locate` to check the current paths for the same selected occurrences in one metadata pass. Supply the original plan and the same page, partition and filters.

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.local wide-capture \
    --plan-stream --metadata-only --review --metadata-page 2 --readiness \
    --occurrences 41 --profile certificate --readiness-class within-read-limit --locate
```

The terminal output includes the original `occurrences` page and a corresponding location status for each item. A path is marked `matched` after the current metadata verifies the saved version. An unavailable or changed version remains `unresolved`. An occurrence without a recorded version is `untracked`. Use `--include-location-only` to report a file still at its recorded address as `location_only` when its version cannot be confirmed. Content stays unread. Use `--max-entries N` to adjust the budget for the current metadata walk and use the original `scans_through` and `occurrences.next_after` to continue.

Exit status 2 reports an unresolved occurrence or a coverage gap in the current walk, saved capture or plan listing. An empty selection or a selection containing only untracked occurrences can return without a source walk. The terminal check refuses redirected output. To resolve individual IDs, use [the direct locator](#locate-a-recorded-occurrence-in-a-local-terminal) with the original partition entry and scan ID, such as `wide-capture-scan-00041`.

#### Compare saved metadata capture plans

```sh
{
  cat ./private-work/earlier.ndjson
  printf '\n%s\n' --
  cat ./private-work/later.ndjson
} | dumbest-security compare-partition-captures DB KEYS domain.local \
      --plan-stream earlier-prefix -- later-prefix
```

Pipe the original plans in the same order as the prefixes, with a line containing only `--` between consecutive plans. Supply one or more distinct prefixes on each side, up to 64 plans within the normal plan stream byte limit. Use `--plan-stream` for batches captured as streams. Omit it for batches captured as single plans. All supplied batches must have metadata-only bindings with the same registry version. The command can recover that version from their bindings. An explicit `--profile-registry` must match every supplied batch.

The command authenticates every plan against its saved binding and resolves each partition against its tracked scope at one scan cutoff. It refuses missing or conflicting captures. It compares the resulting sets under the same chronological and size bounds as `diff-location-cohorts`. The report includes the scan cutoff, incomplete listing counts and the location comparison. Use `--scans-through N` to replay the same scan cutoff. Exit status 2 reports a successful comparison with an incomplete listing or partial capture. Exit status 1 reports a refusal. Source access is unnecessary, so a saved plan can be compared after its directories move.

Save the comparison's JSON output in a private local file before opening it in the desktop. This makes the complete report immediately available to the bounded input reader.

```sh
cat ./private-work/partition-comparison.json |
  dumbest-security-desktop --partition-location-comparison
```

The view shows locations observed in both sets and on each side, along with distinct location counts, capture counts, incomplete listings and partial captures. It displays the scan cutoff used for comparison.

#### Observe pending formats across a saved metadata plan

```sh
cat ./private-work/wide-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic wide-capture \
    --plan-stream --observe-pending
```

Supply the original plan and prefix from the metadata-only capture. For a single-page plan, omit `--plan-stream`. `--observe-pending` verifies the existing metadata binding and uses the saved scan IDs and registry. It requests a content pass on each selected partition with matching metadata. Use `--from-page` and `--until-page` to select an inclusive range in a stream, or `--until` to select the first partitions of a single-page plan.

Each read checks the recorded file version. New or replaced files require a new metadata capture. If a selected metadata capture is missing, the command stops with `missing_capture` and reports its global position. Earlier committed observations are retained. Run the metadata capture again with the original plan and prefix to save any missing partitions. Repeating the observation command skips committed observations and tries the remaining eligible files.

Use `--observe-max-seconds N` to give the selected pages one observation budget of 1 to 3,600 seconds after plan authentication. The launcher checks the budget before starting a partition or an observation batch. A metadata pass or batch already underway can finish, and the launcher refreshes the catalog coverage before returning the receipt. Stopping for the budget returns exit status 2 and `status: "deadline"`. Repeat the same plan to resume from the recorded observations.

Each page reports the number of newly recorded observations, the number of unresolved versions, their counts by reason in `unresolved_reasons` and its observation journal cutoff. The catalog can confirm that a partition has no eligible pending reads under the requested policy. Those partitions count toward `reused_without_source_access`, even if their source directories have moved. Add `--with-headers` to include prefix observations for files above the whole-file limit. Prefix observations and unresolved versions leave content coverage partial. Exit status 2 reports any coverage gap or early stop. Use the page cutoffs and `capture-format-coverage` to examine committed evidence.

Add `--profile LABEL` to restrict the content pass to occurrences classified under that profile in the saved metadata. A partition without eligible pending reads for the selected profile can be reused without source access. Within the selected page or partition window, exit status 0 requires complete metadata and complete content coverage for the profile. The observations still use the original bound plan, exact saved scopes and verified file versions.

Scoped receipts include `profile_coverage` and retain `content_complete` for the whole capture. The single-page report and each page in a stream also include aggregate profile counts from saved partitions and `profile_content_complete`. Pass the same profile to `capture-format-coverage` with the corresponding page cutoff to reproduce its counts.

#### Refine dense capture partitions

```sh
umask 077
dumbest-security scan-partitions --split-depth 2 --page-size 128 \
  --refine-entry-limits --partition-max-entries 4000 \
  --max-entries 100000 --max-seconds 120 -- ./synthetic-root \
  > ./private-work/refined-plan.ndjson

jq -ce 'select(.page.index == 1)' ./private-work/refined-plan.ndjson |
  dumbest-security capture-partitions DB KEYS domain.synthetic refined-page-00001 --metadata-only
```

An opt-in metadata probe tests each recursive selection against the partition entry budget and the saved inventory's 8 MiB cumulative path limit. When either limit is reached, a verified listing of its immediate children can replace the original selection. Direct-file groups also split to fit the entry budget. The resulting schema 4 pages can contain recursive selections at different depths and carry the `entry_budget` applied by `capture-partitions`. The entry budget defaults to 10,000 and can be set up to 19,999.

`--max-entries` bounds the original and replacement listings together. `--max-seconds` bounds the full planning pass and reserves a short window for final binding checks. `--partition-max-seconds` bounds each metadata probe. A branch whose replacement cannot be verified or fitted within the remaining budgets stays in the partial plan. The capture still checks each selection on the live filesystem and can report partial coverage independently of the planning receipt.

Add `--coalesce-small-directories` to refined pages to group consecutive, probed sibling directories in one recursive partition. The combined probe visits and candidate-path bytes must fit the ordinary capture budgets. The schema 5 stream declares those directory roots explicitly. The capture validates the grouped selections and enforces the budgets again on the live filesystem. Existing single-root streams retain their schema.

#### Measure metadata coverage across all planned partitions

```sh
dumbest-security scan-partitions --summary --split-depth 2 \
  --max-seconds 120 --partition-max-entries 4000 --partition-max-seconds 1 \
  -- ./synthetic-root
```

The summary walks the retained selections from one verified listing and returns aggregate counts. `listing` reports the planner's visits, skips and stop reason. `partitions` counts complete, partial, refused and unvisited selections. `partition_stops` counts the first individual stop reason for retained scans that stopped early. `totals` adds visits, candidate paths and skip reasons from the individual scans. A hard-linked file may contribute one candidate per observed path. A file without a name profile contributes to `unprofiled_candidates` when the selected registry retains unprofiled files.

`--max-entries` bounds the listing. `--max-seconds` bounds both the listing and the subsequent scans together. Each partition also has its own entry and time budgets. The command uses the selected directory's metadata-only confinement throughout. No plan, paths, content or catalog is written. Exit status 0 means the listing and all partition scans reported complete coverage within their requested scopes. Exit status 2 reports any coverage gap. Each partition retains its own verification interval on the live filesystem.

The listing and scan stages report access denials, missing paths and verified changes as separate skip reasons. These counts describe the stage that observed them, so a failed binding check may account for an entire discarded scope. Saved captures retain the reason codes emitted at capture time. Desktop summaries display both current labels and the earlier combined label.

### Count candidate paths by filename profile

```sh
dumbest-security scan --summary --filename-profiles -- /path/to/authorized/scope
dumbest-security scan-partitions --summary --filename-profiles --refine-entry-limits \
  --split-depth 2 --max-seconds 120 -- /path/to/authorized/scope
```

`filename_profiles` counts retained candidate paths after the metadata checks. In a direct scan, overlapping selections count a path once. The partitioned report sums the retained partitions and counts replacement scans in place of their discarded parent. Hard links with distinct paths count separately. The totals reconcile with `unique_candidates` or `totals.candidate_paths` and include `unprofiled-file` for retained candidates without a filename match. Older registries that omit unmatched files omit that label.

The direct summary uses schema version 3 and the partitioned summary uses version 2 when these counts are requested. Both report the selected registry revision. A label with zero candidates is omitted. Exit status 2 means the result has partial coverage, so a missing label cannot establish absence from the requested tree. The count is based on filenames and does not confirm file format or the presence of a credential. These summary commands leave the selected tree untouched and do not write a catalog.

Combine `--filename-profiles` with `--symlink-profiles` to see skipped links separately. In a direct scan with both flags, the candidate counts appear under `summary.filename_profiles`.

### Review skipped symbolic links by filename profile

```sh
dumbest-security scan --summary --symlink-profiles -- /path/to/authorized/scope

dumbest-security scan --summary --symlink-profiles -- /path/to/authorized/scope |
  dumbest-security-desktop --symlink-profiles
```

The report wraps ordinary scan coverage and counts skipped symbolic link visits by registry profile. It uses each link's own name and location for the filename rules and includes an unmatched count. The scanner omits the link and leaves its destination untouched. Profile counts describe the walk's skip events, including repeated visits when selected scopes overlap. A link remains a coverage gap and contributes no regular file occurrence, content evidence or lineage edge. Use a separate scan with the destination explicitly selected when that location is known and authorized.

For dense directory trees, use the same option with a partition summary.

```sh
dumbest-security scan-partitions --summary --filename-profiles --symlink-profiles --refine-entry-limits \
  --split-depth 2 --max-seconds 120 -- /path/to/authorized/scope
```

The `symlink_profiles` field breaks down the omissions in `listing.skipped`, `refinements.skipped` when refinement is enabled, and `totals.skipped` for the retained scans. Each breakdown has sorted registry labels and an unmatched count. When a listing replaces a partial scan, only the replacement listing and its retained descendant scans contribute. When refinement fails, the original scan still contributes.

Add `--refine-entry-limits` to retry a recursive selection that reaches its entry, summary index or binding budget. The retry lists immediate children as smaller selections. Exact-file batches are sized to fit the partition entry limit and the scanner's binding budget. The initial listing and the new listings share `--max-entries` and the command shares `--max-seconds` across all work. A child inherits the parent's remaining depth after descending one level.

The report counts replacement selections in `partitions` and their observations in `totals`. The original scan contributes when its replacement listing cannot be verified within the budgets. `refinements` reports attempted and accepted replacements, additional listing visits, policy skips from accepted listings and counts by rejection reason. `peak_pending_path_bytes` records the largest pending queue charge. Replacement listings charge each parent path once and include the stored child names and their records. Earlier reports charged each full child path. The current queue releases the child's charge when its selection is taken for scanning and the parent charge when its last selection is taken. Skipped entries still make coverage partial.

#### Open partitioned discovery in the desktop

Save the aggregate in a private local directory, then send it to the native viewer on an anonymous pipe. Running the two commands separately lets a large scan finish before the desktop's input deadline starts. Exit status 2 from the scan still yields a coverage report.

```sh
coverage=$(mktemp ./coverage.XXXXXX)
dumbest-security scan-partitions --summary --symlink-profiles --refine-entry-limits \
  --split-depth 2 --max-seconds 120 -- /path/to/authorized/scope > "$coverage"

cat "$coverage" | dumbest-security-desktop --partition-summary
```

The window shows file visits, partition outcomes, stop reasons and the omissions from each stage. It displays the requested candidate and skipped-link profile counts separately.

#### Review saved format coverage

```sh
dumbest-security capture-format-coverage DB KEYS domain.synthetic lab-scan-00001 \
  --scan lab-scan-00002 --through OBSERVATION_SEQUENCE
```

Select up to 512 distinct saved scans. The query opens the catalog read-only and counts observed candidates, candidates awaiting an observation, tracked files above the read limit and candidates without version tracking. The count of prefix observations is included under `prefix_observed`. It reads the journal and scan inventory in one transaction at the supplied cutoff or the latest cutoff if omitted. Use the same scan IDs and cutoff to reproduce the coverage counts.

To browse the same coverage in the native desktop, send the bounded snapshot through an anonymous pipe.

```sh
dumbest-security capture-format-coverage DB KEYS domain.synthetic lab-scan-00001 \
  --scan lab-scan-00002 --through OBSERVATION_SEQUENCE --profile unprofiled-file --snapshot |
  dumbest-security-desktop --capture-format-coverage
```

Use `--profile LABEL` to add counts for the selected saved profile at the same cutoff. The profile must be available in the registry of each scan. The desktop selects captures by catalog sequence and shows the coverage for all profiles alongside any requested profile. **Gaps only** keeps captures with partial metadata coverage or a candidate without a complete verified read in the selected profile, or across all profiles when the selection is omitted. The snapshot contains numeric capture positions and aggregate counts. The desktop validates it before displaying the view.

For an operator catalog, supply its own domain such as `domain.local`. The query then measures readiness from saved metadata. It counts candidates with a tracked file version within the read limit, tracked candidates above the limit, and candidates without a tracked version. Use `--profile certificate` or `--profile crypto-material` to narrow the counts using filename evidence. The read-only query opens neither the source files nor the content observation journal in this mode. Its cutoff is zero. Snapshot versions 3 and 4 identify the local metadata view, and the desktop presents readiness without implying that any content was inspected. Version tracking and size indicate which files could be considered for a separately approved read.

### Find declared evidence on an identity page

```sh
dumbest-security identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-format-evidence find-evidence kdbx-header
dumbest-security identity-snapshot DB KEYS domain.synthetic 7 EFFECTIVE_AT --formats-through 5 |
  dumbest-security from-identity-snapshot find-evidence kdbx-header
```

Supply one exact [recorded evidence label](file-profiles.md#find-samples-by-recorded-evidence). The search selects memberships with an effective declaration whose sample carries the label. Each match includes the declaration and membership sequences, effective time, observed time, detector rule version and any prefix-only status. The result uses the current identity page and its `formats_through` cutoff. Follow the identity page's `next_after` cursor with the same cutoffs to search additional memberships. Empty results describe the declarations on that page. Unreviewed and withdrawn memberships do not supply evidence about a file's contents.

### Trace workload references to members with declared evidence

```sh
dumbest-security identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-references --with-format-evidence impact-evidence kdbx-header
dumbest-security identity-snapshot DB KEYS domain.synthetic 7 EFFECTIVE_AT --references-through 1 --formats-through 5 |
  dumbest-security from-identity-snapshot impact-evidence kdbx-header
```

The query starts with the exact label on effective format declarations. It groups active workload references to those same occurrences by their capture-scoped workload ID. The result includes each matching member's format receipt and version membership assertion, plus the reference interval, observation date and support IDs. Workloads reflect operator declarations within the selected page and effective time. Runtime use requires separate evidence.

Keep the identity, format and workload reference cutoffs to replay the result. If `next_after_workload` appears, pass it after the label to see the next 32 workload groups for that membership page. For the next membership page, use `--after` with its membership cursor and start that page's workload list from the beginning. An empty list describes the supplied page and its cutoffs.

### Trace workload references to members with verified observations

```sh
dumbest-security identity-view DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-references --with-verified-formats impact-verified-evidence sqlite-header
dumbest-security identity-snapshot DB KEYS domain.synthetic 7 EFFECTIVE_AT --through 9 --references-through 2 --verified-formats-through 12 |
  dumbest-security from-identity-snapshot impact-verified-evidence sqlite-header \
    --second-label prefix-sample --observed-by-effective-time
```

This query joins the latest archived format observation for each exact capture and occurrence ordinal to the effective identity page. It uses the reports saved by `capture-formats` and `observe-occurrence-formats`, including reports captured before identity assignment. The member's identity and every workload reference still come from operator declarations. Members in other scans need their own observations, even when they point to the same asset version.

The identity and workload reference journals select their records at `EFFECTIVE_AT`. The observation journal uses its own `verified_formats_through` cutoff and preserves the actual observation date, which can be later than `EFFECTIVE_AT`. Keep all three cutoffs to replay the page. A report retains its prefix-only status and bounded labels. The result counts page members, observed members and prefix-only members. A missing report or workload is a gap in the selected evidence. Runtime use needs separate evidence.

Add `--second-label` to require both distinct labels in the selected sample. With `--observed-by-effective-time`, only samples recorded at or before `EFFECTIVE_AT` support workload matches. The response includes `observed_after_effective_time` for the selected samples excluded by date while retaining the original coverage totals and observation cutoff. To select an earlier revision, request an earlier observation sequence cutoff.

Append `next_after_workload` after the evidence options for the next group of 32 workloads. Use `--after` with the membership cursor and the same cutoffs for the next identity page. Start the workload cursor afresh on each membership page.

For the local viewer, pipe the same export into `dumbest-security-desktop --identity-snapshot` and choose **Verified format impact**. The tab groups the declared references and shows observations and collection dates. It offers a second label and **Only samples observed by the effective time**. The version 4 page carries redacted observations and numeric capture and ordinal anchors within the existing 768 KiB limit. It can also carry effective format declarations when explicitly requested. [PostgreSQL identity impact workflow](postgres.md#trace-identity-impact-from-archived-format-observations)

### Open an identity page in the desktop explorer

For an owner-authorized local catalog, export native identity evidence without
workload references:

```sh
set -o pipefail
dumbest-security identity-snapshot DB KEYS DOMAIN ASSET EFFECTIVE_AT --with-format-evidence --with-verified-formats |
  dumbest-security-desktop --identity-snapshot
```

Local pages use schema 5 with the required `local_catalog` source marker. The
viewer labels them **Local catalog identity snapshot**, and derived CLI queries
retain `synthetic: false`. The reconstructed graph uses a fixed local projection
namespace; the private catalog domain is absent. Format declarations with a
sample require a recorded-file verification marker. The reader checks the
producer's typed claims and internal consistency; it does not independently
authenticate the source catalog. Withdrawals retain their explicit
state. The existing 768 KiB limit, numeric anchors, journal cutoffs and strict
decoder apply. These pages are local sensitive outputs, not Git artifacts.
Workload references, location reviews and portable identity comparisons remain
unavailable for local pages until their contracts preserve local provenance.

Export one effective page from a `domain.synthetic` catalog directly to the local viewer.

```sh
set -o pipefail
dumbest-security identity-snapshot DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-references |
  dumbest-security-desktop --identity-snapshot
```

In the window, the asset opens in the Impact tab. The header shows the page's effective time and journal cutoffs. The Lineage and Catalog views explore the same effective membership page. When the header shows a next cursor, open a fresh snapshot with `--after` and the same effective time and cutoffs.

The CLI can also read the page from anonymous stdin using `from-identity-snapshot impact asset.7` or `from-identity-snapshot catalog`. The 768 KiB version 1 format carries numeric identifiers and times, capture coverage, profile labels, membership declarations and the selected workload references. The reader validates the typed records and reconstructs the graph locally. Catalog keys, source names, location tags, provenance run names and the review journal stay in the local catalog. The desktop uses its existing isolated Wayland connection.

Add `--with-format-evidence` to open the selected memberships with their effective format declarations. Reuse the displayed format sequence with `--formats-through N` to replay the same cutoff on another page or at an earlier effective time.

```sh
dumbest-security identity-snapshot DB KEYS domain.synthetic 7 EFFECTIVE_AT --with-format-evidence |
  dumbest-security-desktop --identity-snapshot
```

Use **Filter declared evidence** in the catalog sidebar to select a label from the current page. Select an occurrence to see its declared observations, sample capture time, zero-based position within its report, detector version and any prefix-only status. A withdrawal is displayed explicitly. This option emits a version 2 page with the same size limit and graph. The additional record uses only membership and declaration sequences, effective times and the selected sample's fixed metadata. Local report IDs, event IDs and journal heads stay in SQLCipher. The CLI exposes the typed results by occurrence ID in `identity_snapshot.format_evidence.members`.

Include workload references on the same page to open **Evidence impact**. Select a label in the sidebar, then follow a workload or occurrence from the resulting declared references into its lineage.

### Compare an asset's potential impact across two dates

`identity-impact-diff` resolves effective membership and reference validity separately at the two RFC3339 instants. It uses one catalog read transaction and the same journal and optional attachment cutoffs for both. The response includes both membership maps and impact traversals. Reuse their cutoffs to replay the comparison after new decisions or attachments.

```text
identity-impact-diff DB KEYS domain.synthetic 7 START END
identity-impact-diff DB KEYS domain.synthetic 7 START END --through 2 --references-through 1
```

`changes.gained` and `changes.lost` describe reachability at the two instants. `changes.changed` lists nodes whose minimum hop count or confirmed-path status changed. Empty membership yields an empty reachability result with incomplete source coverage. All paths into declared membership retain their evidence confidence.

`assertion_changes` compares the recorded relationships traversed at each instant. It groups assertions by relation and directed endpoints, and shows the supporting assertion IDs and confidence on each side. A new assignment can change the support for a relationship while both the relationship and its reachable nodes remain visible. An earlier-only or later-only relationship describes the supplied evidence at those dates.

The comparison combines up to eight pages at each instant, covering up to 800 memberships, or 256 with references enabled. Each endpoint has a budget of 16,384 impact links. It stops before including a page that would exceed the link budget. Versions and workloads shared across pages appear once in the reachability result, with their supporting links retained.

If a page or link budget is reached while results remain, the corresponding endpoint shows the cursor of its last included page. If either endpoint needs another page or its traversal is truncated, `comparison_complete` is false and both `changes` and `assertion_changes` are null. The flag describes completion over the available declaration pages and traversals. Partial source coverage is reported on each endpoint independently.

Use `--with-reviews` or `--reviews-through N` to evaluate location reviews at both instants under one review sequence cutoff. `review_changes` lists the projected occurrence IDs present at both instants whose effective review changed. The two membership maps carry the before and after decisions. `review_changes` is null if either membership list is incomplete.

Use `--with-format-evidence` or `--formats-through N` to compare effective format declarations under one format cutoff. The report's `format_evidence.changes` contains both visible declaration records per affected occurrence. The disposition distinguishes a declaration, an update, a withdrawal, replacement of an earlier membership with a newly annotated one, and the end of the earlier membership's format evidence. A new receipt can report the same observations. These are changes to recorded declarations. The graph and its reachability comparison use the original membership and workload evidence. The list is null when either membership endpoint is incomplete.

#### Open the comparison in the desktop explorer

Export both effective views from a `domain.synthetic` catalog directly to the local viewer.

```sh
set -o pipefail
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references |
  dumbest-security-desktop --identity-comparison-snapshot
```

The window shows gained and lost paths, changes in path length or confidence, and the available paths at either instant. In Assertion changes, expand a relationship and select a supporting assertion ID. Assertion evidence shows the directed endpoints, confidence, observation time, effective interval and supporting observations on each side. You can also enter an ID directly there, including for an unchanged assertion. The window identifies the endpoint that reached a traversal limit or needs another page. Each instant has the same eight-page and 16,384-link budgets as the CLI comparison. Use the same `--through` and `--references-through` cutoffs to replay the view.

The 6 MiB comparison format contains typed identity pages from one catalog read transaction. The viewer rebuilds the two graphs in memory and compares their potential impact. `from-identity-comparison-snapshot` reads the same anonymous pipe for a JSON report. Reviews remain available in the local catalog comparison.

For one assertion, use the same snapshot with `from-identity-comparison-snapshot assertion RELATIONSHIP_ID`. Take the ID from an impact link or an assertion change. The response includes both endpoint contexts and the selected evidence on each side where the relationship was reached. It preserves any membership continuation cursor or traversal limit. Observation identifiers and rule labels are derived from the supplied pages, including when a stored comparison is reopened after the journals advance.

Select a reached node or enter its ID in **Dependency paths** to see how the comparison reaches it. The CLI accepts `from-identity-comparison-snapshot path TARGET_ID` on the same pipe. It returns an ordered route at each date where the supplied evidence reaches the target. Each step runs from dependency to dependent and carries the link used in the traversal. Select an assertion ID in a route to open its dates and observations.

The shortest route prefers confirmed evidence when two routes have the same number of steps. A longer confirmed route can also appear alongside a shorter possible route. Each route is recovered from one supplied page. The endpoint reports any remaining membership cursor, traversal limit or partial source coverage, which qualifies how much can be concluded from the supplied routes.

Add `--with-format-evidence` to export a version 2 comparison and open the Format changes tab. Replay the displayed format sequence with `--formats-through N`. The reader verifies both endpoints use that same cutoff. It rejects conflicting contents for a shared receipt or the omission of a known effective declaration on a shared membership.

#### Compare the versions referenced by each workload

Open **Workload versions** in a comparison exported with `--with-references`, or query the same comparison on the CLI.

```sh
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references |
  dumbest-security from-identity-comparison-snapshot workloads
```

The view groups reached references by the workload's capture-scoped ID and lists the recorded versions at both dates. A workload can retain one version and gain another. Changes to reference or membership evidence appear separately when the version set is the same. Earlier-only and later-only rows describe the supplied declarations. A workload number reused in a different capture has its own row. Expand a row to open the exact occurrence's reference and identity-membership assertions, or select the workload to see its dependency paths.

Each row's `reference_changes` shows the declared start or end that fell between the selected dates and any change to the same occurrence's effective membership, including its supporting version and membership IDs. An interval can end at the same time that the occurrence changes version. Both facts appear in that case. An occurrence absent from the later selected membership is a statement about that asset's supplied view. Use the [occurrence history](#open-an-occurrence-in-the-desktop-explorer) at the same identity cutoff to check for a withdrawal or an assignment to another asset.

Add `--with-membership-decisions` when exporting the comparison to include the effective decision at the date where each occurrence was outside the selected asset. The workload view exposes that receipt in `membership.outside_membership`, alongside any reference expiry. It distinguishes a withdrawal, assignment to another asset with its declared version, and an earlier date with no effective declaration.

~~~sh
set -o pipefail
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references --with-membership-decisions |
  dumbest-security from-identity-comparison-snapshot workloads
~~~

Open the **Membership decisions** tab in the desktop or use `from-identity-comparison-snapshot membership-decisions` to see these decisions without a workload filter. This version 5 export retains one record for each one-sided occurrence, under the same identity cutoff as the comparison. If a membership endpoint needs another page, the decision list is null. Archive and replay the result in its originating catalog, where both endpoint selections and the attached decisions can be checked against the journal.

The CLI returns up to 32 rows in workload ID order. Use `workloads AFTER_WORKLOAD` with the returned `next_after` and the same comparison to continue. An unfinished membership page or a truncated traversal yields a null `items` field. Source coverage is reported on each endpoint. The same query works when reopening a saved comparison.

#### Compare workload versions by declared format evidence

Include both journals and pass one exact evidence label to the workload comparison.

```sh
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references --with-format-evidence |
  dumbest-security from-identity-comparison-snapshot workloads --evidence credential-value-reference
```

At each date the comparison selects references to occurrences whose effective format declaration contains the requested label. A row can change when a reference starts or ends, when the occurrence changes version or membership, or when the format declaration is revised or withdrawn. The response includes both effective declarations when they differ and reports reference intervals and membership changes independently. An earlier-only match can describe a continuing workload reference whose occurrence lost the selected label.

In **Workload versions**, choose a label from **Filter workload evidence** and expand **Supporting assertions** to inspect the receipts. Use the same label and append `next_after` to the CLI query for more rows. The comparison uses the original cutoffs in the saved export and withholds rows if either endpoint is incomplete. Runtime use requires its own evidence.

#### Compare workload versions by verified format observations

```sh
dumbest-security identity-impact-diff DB KEYS domain.synthetic 7 START END --with-references --verified-evidence sqlite-header

dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references --with-verified-formats |
  dumbest-security from-identity-comparison-snapshot workloads --verified-evidence sqlite-header \
    --second-label prefix-sample --observed-by-effective-time
```

The comparison selects effective workload references to exact occurrences with the chosen archived observation. Both dates use one observation sequence cutoff. Membership and reference validity are evaluated at each requested effective date, and each archived observation carries its actual collection date. A shared occurrence must carry the same observation on both dates, even if its membership points to a different version.

Changed rows include the reference boundary, any change in membership and the verified observation supporting the match. The endpoint counts distinguish observed members and prefix-only coverage. Workload IDs remain capture-scoped. The reader withholds changes when it reaches the membership or traversal budget.

The direct and offline comparison queries accept `--second-label` and `--observed-by-effective-time`. The time option compares each observation with that endpoint's effective date. If the matching sample was only available by the later date, the result records the later support and identifies the earlier evidence delay on the affected reference. The desktop exposes both options under **Verified format labels**.

Use the returned identity, reference and verified format cutoffs to replay the same comparison. Supply `--verified-formats-through N` to pin observations. Continue after `next_after` with `--workloads-after ID` for the direct query, or append the ID to the pipe-reader query. In **Workload versions**, use **Verified format labels** and expand **Supporting assertions** to inspect the report and its prefix status.

The version 3 comparison carries bounded identity pages, numeric observation anchors and redacted samples. SQLCipher and PostgreSQL can save and reopen it in the same catalog that produced the comparison. The catalog checks the original evidence when importing or reopening it. [PostgreSQL commands](postgres.md#synthetic-identity-comparisons)

#### Review workload continuity across captures

Use the two reference IDs returned by the workload comparison when an operator has evidence that the earlier and later workload entries represent the same workload. Choose reference IDs that point to the earlier and later observations of the file. Both captures need recorded file object evidence, such as a scan saved with `--record-move-evidence` or a capture created by `capture-formats`.

```sh
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references \
  --review-workload-pair reference.1.17.00000 reference.2.19.00001 REVIEWED_AT |
  dumbest-security from-identity-comparison-snapshot workloads
```

The local catalog checks for one matching recorded object in each capture under the same scope and boot. It accepts a match at the same or at a different location. The references must be active in their respective endpoint views, and the review time must be at or after both reference observation dates. This explicit review supplies the workload correspondence. The file object check supplies evidence about the referenced file.

The workload comparison groups the pair under the earlier workload's ID. Both original workload IDs and reference IDs still open the original assertions with their observation and effective dates. The supporting assertions retain the declared reference boundaries and any membership or version changes. In the desktop **Workload versions** tab, follow either original workload into its own dependency paths. A filter such as `workloads --verified-evidence json-object` applies to the two endpoints independently and uses the same workload pairing. Use `--with-verified-formats` when exporting for that filter.

Up to 32 pairs fit in one version 4 comparison. Each workload can participate in one review in the comparison. The anonymous pipe reader checks the typed anchors, dates and consistency of the supplied pages. The original object check took place in the local catalog. Use the same identity, reference and optional format cutoffs plus the original pair and review date to reconstruct the comparison. The encrypted local comparison collection can also reopen the reviewed data directly.

Use `export-workload-object-source` to transfer the redacted object-check outcome along with the exact portable scans. PostgreSQL can then replay the workload pairing against its own identity and reference journals. [PostgreSQL commands](postgres.md#review-workload-continuity-with-a-bound-file-object)

#### Save and reopen a synthetic identity comparison

Save a comparison in the local catalog's separate collection keyed by a caller-assigned run. Run IDs in this collection are independent of scan runs. Include `--with-format-evidence` to preserve effective declarations or `--with-verified-formats` to preserve the archived observations.

```sh
set -o pipefail
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references --with-format-evidence |
  dumbest-security put-identity-comparison DB KEYS domain.synthetic comparison-7
dumbest-security get-identity-comparison DB KEYS domain.synthetic comparison-7 |
  dumbest-security from-identity-comparison-snapshot
```

The export and import use anonymous pipes. You can reopen the saved report with `dumbest-security-desktop --identity-comparison-snapshot` as well. Reopening derives changes from the stored pages and their original cutoffs, even after the underlying journals advance. An identical retry succeeds and a different comparison for the same run is refused. `list-identity-comparisons DB KEYS domain.synthetic [AFTER_RUN]` returns up to four summaries in run order, with the effective dates, cutoffs and membership paging status. Summaries include `formats_through` and `verified_formats_through` for the journals selected at export, including zero cutoffs. Reviewed comparisons also include `workload_review_count`. Reads, listing, verification and encrypted copy revalidate the stored comparison. [PostgreSQL commands](postgres.md#synthetic-identity-comparisons)

Versions 3 through 5 require the underlying evidence in the receiving SQLCipher catalog. Saving, reopening, listing and verification replay the supplied pages with their original cursors and cutoffs. For each workload review, the same read view also checks the recorded object pair and its location comparison. Version 5 re-resolves each attached membership decision. A verified encrypted copy carries the required evidence. An older archive without matching local evidence fails catalog validation and stays on disk. The sealed pipe reader can open self-contained exports for structural inspection. Versions 1 and 2 can be saved as portable reports.

## Store portable workload references

`put-lineage DB KEYS domain.synthetic RUN` reads one typed lineage projection from an anonymous pipe. It attaches the declarations only if the projection's scan matches the selected immutable scan. The base must already exist in the encrypted catalog. A matching retry succeeds, and a conflicting declaration set or base scan is refused. `get-lineage DB KEYS domain.synthetic RUN` returns the stored projection for the CLI or native viewer.

`lineage-snapshot` builds the envelope from a saved scan and a declaration array. The [wire contract and PostgreSQL examples](postgres.md#declared-workload-references) describe positions and times. Supply synthetic declarations with `observed_ns` at or after completion of the selected scan.

```sh
set -o pipefail
cat declarations.json |
  dumbest-security lineage-snapshot "$catalog_dir" "$key_dir" domain.synthetic run1 |
  dumbest-security put-lineage-with-receipt "$catalog_dir" "$key_dir" domain.synthetic run1
dumbest-security get-lineage "$catalog_dir" "$key_dir" domain.synthetic run1 |
  dumbest-security from-lineage-snapshot lineage occ.00000
```

The declaration set is stored once per scan in SQLCipher, with a foreign key to the saved run. Catalogs from format 15 onward assign the local attachment sequence in the same transaction. `put-lineage-with-receipt` returns the sequence with `stored: true`, including on an identical retry. Use that sequence as `references_through` for the capture query. A copy from an earlier format assigns baseline sequences to existing attachments in scan commit order. Encrypted copying and verification check the saved attachments and sequences. Portable output carries the scan profile metadata and declared references.

### Replay capture lineage at an attachment cutoff

Use the same [capture lineage projection](postgres.md#replay-capture-lineage-at-an-attachment-cutoff) in SQLCipher and PostgreSQL. SQLCipher checks the saved scan, journal head and visible receipt in one read transaction. Supply just the schema version to select the current head, or pass `references_through` from an earlier export to reopen that prefix.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security capture-lineage-snapshot "$catalog_dir" "$key_dir" domain.synthetic run1 |
  dumbest-security from-capture-lineage-snapshot source
```

The export works before the first declaration attachment and preserves the scan coverage even at cutoff zero. The same projection supports `lineage`, `impact`, `timeline` and `impact-diff` in the offline CLI, or `--capture-lineage-snapshot` in the desktop. Use the query's effective and knowledge dates to filter declarations within the fixed journal prefix. The catalog's run ID remains local.

### Browse the workload attachment journal

Use the receipt page to discover which captures received a declaration batch by a selected journal cutoff.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security workload-receipt-page "$catalog_dir" "$key_dir" domain.synthetic |
  dumbest-security from-workload-receipt-page
```

Each page has up to eight receipts in attachment sequence order. A row includes the local capture number, completion time in UTC nanoseconds, scan coverage and number of declarations. Use the local `history` command to map a capture number to its run ID. The page carries neither the declarations nor the run names.

The first request can omit `through` to select the current journal head. Continue with `after` set to `next_after` from the last page and `through` set to the original cutoff. Both the rows and the lookahead must refer to valid stored scans and canonical declaration batches. The cutoff is also accepted as `references_through` in a capture lineage request. Receipt order reflects attachment. The declarations in each batch have their own effective dates. [PostgreSQL receipt page](postgres.md#browse-the-workload-attachment-journal)

### Compare declared workload references across two captures

Select two saved captures by run ID and pair the occurrences to compare by ordinal. Both captures are read at a shared workload receipt cutoff. Use this request shape with synthetic captures and enlarge the `files` array for up to 128 distinct pairs.

```json
{
  "schema_version": 1,
  "earlier": {"run": "old-scan", "as_of": "2099-06-02T00:00:00Z"},
  "later": {"run": "new-scan", "as_of": "2099-06-03T00:00:00Z"},
  "references_through": 2,
  "files": [{"earlier": 0, "later": 1}],
  "alignment": {"workloads": [{"earlier": 7, "later": 19}]}
}
```

```sh
set -o pipefail
cat comparison-request.json |
  dumbest-security compare-capture-lineage "$catalog_dir" "$key_dir" domain.synthetic |
  dumbest-security from-capture-lineage-comparison report
```

The report shows each pair's observed profiles and the paired and unpaired workload references. Supply an empty `workloads` list to see the declarations separately. Matching ordinal or workload numbers carry no correspondence across captures. The selections represent the caller's declared alignment. File identity and runtime consumption require their own evidence.

Each `as_of` date evaluates the inclusive start and exclusive end of the declared interval. Optional `known_at` dates bound when declarations were observed and default to `as_of`. Both dates must be at or after their capture's completion and advance in capture order. Omit `references_through` for the current attachment head, or reuse the returned sequence after later writes. An attached batch may have no known declaration for a paired file. The report distinguishes that case from an ended or scheduled reference and shows whether either capture had partial coverage.

Use `from-capture-lineage-comparison impact earlier.occ.00000` to query potential impact in the earlier capture. Each side's graph shows active known declarations under its own namespace. `dumbest-security-desktop --capture-lineage-comparison` opens the report and links the selected occurrences to their graph. The typed snapshot carries redacted declarations at the chosen receipt cutoff, enough to replay the report and graph. The export omits the original run IDs and paths. [PostgreSQL replay](postgres.md#compare-declared-workload-references-across-captures)

### Archive a capture lineage comparison

Save the comparison with the same request used for `compare-capture-lineage`. The catalog selects the receipt cutoff, computes the comparison and binds it to both saved runs in one transaction. Saving returns the cutoff with `stored: true`. Supply `references_through` to save a comparison at a specific prefix. An identical request under the same archive ID returns the original cutoff, including when the cutoff was omitted and later receipts have arrived.

```sh
set -o pipefail
cat comparison-request.json |
  dumbest-security save-capture-lineage-comparison "$catalog_dir" "$key_dir" domain.synthetic review-1

dumbest-security get-capture-lineage-comparison "$catalog_dir" "$key_dir" domain.synthetic review-1 |
  dumbest-security from-capture-lineage-comparison report
```

`list-capture-lineage-comparisons DB KEYS domain.synthetic [AFTER_ARCHIVE]` returns up to four summaries in archive ID order. Continue with the returned `next_after` cursor. Reopening, listing and catalog verification recompute the comparison from its original captures and receipt prefix. A changed alignment or cutoff under the same archive ID is refused. A verified encrypted copy carries both the comparison and its source bindings. The reopened snapshot also feeds the native viewer. [PostgreSQL archive](postgres.md#archive-a-capture-lineage-comparison)

## Store synthetic Kubernetes reference reports

Catalogs from format 16 store [Kubernetes reference reports](reference-governance.md#open-the-kubernetes-report-in-the-desktop-explorer) under an opaque run ID. Use `copy` to migrate an older catalog. The destination uses its own encrypted database and preserves existing workload attachment sequences.

```sh
set -o pipefail
cat fixtures/kubernetes-references-v1.yaml |
  dumbest-security synthetic-kubernetes 2026-03-01T00:00:00Z snapshot |
  dumbest-security put-kubernetes "$catalog_dir" "$key_dir" domain.synthetic example
dumbest-security list-kubernetes "$catalog_dir" "$key_dir" domain.synthetic
dumbest-security get-kubernetes "$catalog_dir" "$key_dir" domain.synthetic example |
  dumbest-security from-kubernetes-snapshot impact asset.1
```

`put-kubernetes` validates the typed report before writing. Retrying the same report under the same run ID succeeds. A different report for the same run ID is refused. The list returns up to 100 summaries in run ID order with an exclusive `next_after` cursor. Reads and verification check the stored representation. `get-kubernetes` writes to an anonymous output pipe. The desktop can open the same report with `--kubernetes-snapshot`. [The PostgreSQL worker](postgres.md#synthetic-kubernetes-reference-reports) accepts the same report with a numeric run ID.

To transfer a saved report with its original archived scan, run `export-kubernetes-source DB KEYS domain.synthetic REPORT PG_SCAN_RUN` on an anonymous output pipe. The export checks the original tracked positions and reads the portable scan in the same SQLCipher transaction. `PG_SCAN_RUN` is the run number assigned when the destination imports that scan. [Bound PostgreSQL report](postgres.md#bind-a-kubernetes-report-to-an-archived-capture)

## Store synthetic Kubernetes comparisons

Format 17 stores a [paired report](reference-governance.md#compare-two-synthetic-kubernetes-captures) of up to 192 KiB under a run ID. It contains both redacted captures and their numeric alignment. The separate collections allow one run ID to identify a comparison and an individual snapshot independently. Replaying a comparison derives changes from the stored evidence.

```sh
set -o pipefail
dumbest-security synthetic-kubernetes-between \
  2026-03-01T00:00:00Z fixtures/kubernetes-references-v1.yaml \
  2026-03-02T00:00:00Z fixtures/kubernetes-references-later-v1.yaml \
  2026-03-03T00:00:00Z snapshot |
  dumbest-security put-kubernetes-comparison "$catalog_dir" "$key_dir" domain.synthetic pair1
dumbest-security list-kubernetes-comparisons "$catalog_dir" "$key_dir" domain.synthetic
dumbest-security get-kubernetes-comparison "$catalog_dir" "$key_dir" domain.synthetic pair1 |
  dumbest-security from-kubernetes-comparison changes
```

The paired import and export use anonymous pipes. An identical retry succeeds and a conflicting write is refused. The listing summarizes capture times and workload counts and returns an exclusive cursor after 100 runs when more exist. Read, listing, verification and encrypted copy revalidate stored records. Pipe the export into `dumbest-security-desktop --kubernetes-comparison` to open both captures in the desktop. [PostgreSQL commands](postgres.md#synthetic-kubernetes-comparisons)

To reopen a comparison against archived captures in PostgreSQL, first export both original scans with `snapshot`. Then use `export-kubernetes-comparison-source DB KEYS domain.synthetic REPORT EARLIER_PG_RUN LATER_PG_RUN`. The export reads the saved comparison, both source captures and all selected occurrence positions in one SQLCipher transaction. It requires object-attributed endpoints and originally tracked positions. The two destination run numbers identify the portable scans you import into PostgreSQL. [Bound Kubernetes archive](postgres.md#bind-kubernetes-comparisons-to-archived-captures)

### Bind saved Kubernetes reports to local captures

In SQLCipher format 49, bind a saved object-attributed report to the original tracked scan in the same catalog. For a comparison, supply the scans in its original earlier and later order.

```sh
dumbest-security bind-kubernetes-source DB KEYS domain.synthetic REPORT SCAN
dumbest-security bind-kubernetes-comparison-source DB KEYS domain.synthetic PAIR EARLIER_SCAN LATER_SCAN
```

The command records the binding in one transaction after checking the capture metadata and every recorded occurrence. It accepts an identical retry. Reads, listings, exports and `verify` recheck the binding, so a failed binding check also prevents publication through encrypted copy or recovery. These checks use the stored scan history and work after the original manifests move. Authenticating the report producer requires separate evidence.

Copying a format 48 catalog brings its portable reports forward. Add a local binding to eligible reports after migration. Redacted reports use the existing PostgreSQL transfer format.

## Store synthetic format reports

`put-format` accepts a validated format snapshot of up to 4 KiB on anonymous stdin. It can initialize a fresh catalog after validating the report. Supply existing private directories by absolute path and initialize the key directory first. `get-format` retrieves the report for the same opaque run ID. The report keeps its format labels, field hints and any directory coverage counts. Version 3 reports also keep the filename profile labels from [`--with-profiles`](file-profiles.md#combine-filename-and-content-observations). Version 4 identifies [prefix-only samples](file-profiles.md#recognize-headers-in-oversized-files). Version 5 includes [directory sample positions](file-profiles.md#continue-through-the-eligible-files-in-a-synthetic-tree). Version 7 records [counts of omitted unsupported entries](file-profiles.md#count-unsupported-entries-in-a-synthetic-tree). The listing includes the prefix count, sample window and omission counts when present.

```sh
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z --with-profiles -- fixtures |
  dumbest-security put-format /ABS/CATALOG /ABS/KEYS domain.synthetic 91
dumbest-security list-formats /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-format /ABS/CATALOG /ABS/KEYS domain.synthetic 91 |
  dumbest-security from-format-snapshot overview
```

Identical retries of a report succeed. A different report for the same format run is refused. Format run IDs belong to their own collection and sample positions refer only to that report. A format report establishes no link to an occurrence in scan history or to a credential identity. `verify` revalidates the stored reports, and encrypted `copy` includes them. Copies of catalogs older than format 6 gain an empty format report collection.

Version 8 reports cover [synthetic trees with up to 1,024 visited entries](file-profiles.md#set-an-entry-budget-for-a-wider-synthetic-tree). The stored coverage and listing use the same fields and 4 KiB limit as the earlier formats.

Use `from-format-snapshot find-evidence LABEL` in place of `overview` to select samples by a [recorded format observation](file-profiles.md#find-samples-by-recorded-evidence). The same query accepts the output of the isolated PostgreSQL broker's `get-format` command.

Use `from-format-snapshot credential-coverage LABEL` to [review which samples could be assessed](file-profiles.md#check-coverage-of-a-credential-evidence-rule). The sealed reader uses only the stored format, rule version, sample scope and recorded observations.

To compare observations from two selected samples, stream both immutable exports into [`compare-format-snapshots`](file-profiles.md#compare-two-synthetic-captures). The comparison operates on the validated snapshots in the offline reader.

`list-formats /ABS/CATALOG /ABS/KEYS domain.synthetic [AFTER_RUN]` returns up to 100 summaries in byte order by run ID. A summary contains the observation time, snapshot and rule versions, sample and field-hint counts, and directory coverage when recorded. Version 3 adds the filename registry version, the number of samples with a matching profile and the number with a field hint but no matching profile. Use `get-format` for the individual observations. Supply the returned `next_after` as `AFTER_RUN` for the next page. A null cursor marks the end. Each page observes a separate read. To include a report saved at or below your current cursor, start the listing again.

## Attach workload references to a format capture

Format 22 accepts one immutable reference set for a saved format report. The declaration's zero-based `occurrence` selects a sample in that exact report, so an extensionless file can support a reference. Use the format query's `sample.NN` IDs to find the positions. Workload numbers are local to the supplied declarations.

```sh
set -o pipefail
{
  dumbest-security get-format /ABS/CATALOG /ABS/KEYS domain.synthetic 91
  printf '%s\n' '[{"workload":7,"occurrence":0,"observed_ns":1772323200000000000,"valid_from_ns":1772323200000000000}]'
} | dumbest-security bind-format-references |
  dumbest-security put-format-lineage /ABS/CATALOG /ABS/KEYS domain.synthetic 91
dumbest-security get-format-lineage /ABS/CATALOG /ABS/KEYS domain.synthetic 91 |
  dumbest-security from-format-lineage impact sample.00
```

`bind-format-references` reads one compact report line followed by a JSON array of up to 128 declarations. Each sample and workload pair can appear once. Timestamps are UTC nanoseconds. The observation time must be at or after the report's capture time. The validity window includes `valid_from_ns` and excludes the optional `valid_to_ns`. The resulting graph keeps the sample's recorded format evidence and links the workload through a declared relationship.

The attachment needs the original saved report. An identical retry succeeds and a conflicting declaration set or base report is refused. Reopening and encrypted copying check the attachment against that same report. Use `from-format-lineage find-evidence LABEL` to look up samples in the linked graph, or pipe the export to `dumbest-security-desktop --format-lineage`. The workflow describes declared references in a partial capture. Runtime consumption and membership in other captures require separate evidence.

### Link Compose secret declarations to selected files

Supply one synthetic Compose manifest followed by `--` and the selected files. The worker pins and reads the whole selection under the existing file guard. Once the descriptors are closed, it matches literal secret names in `services.*.secrets` and `services.*.build.secrets` against definitions in the manifest's top-level `secrets` map.

```sh
dumbest-security synthetic-compose-lineage EFFECTIVE_AT synthetic-compose.yaml -- ./synthetic-data/selected-key |
  dumbest-security from-format-lineage compose-coverage
```

Literal absolute `file:` paths and relative paths based at the manifest directory can match the selection. Parent traversal, interpolation, external secrets and environment-backed definitions contribute to deferred coverage. A named secret absent from the manifest and a literal file absent from the selection have separate counters. The same file can support a service reference, a build reference, or both at once. The capture accepts up to 32 services, 128 secret uses and 63 candidate files. It uses service ordinals in lexical name order and zero-based file positions. Position zero identifies the manifest.

The version 5 lineage report carries the original format capture, its numbered references and per-service coverage. Use `from-format-lineage snapshot` to save the base report under the same run ID as the `put-format-lineage` attachment. Both catalogs reopen the projection through their existing format collections. The CLI and desktop use the recorded positions for lineage and impact queries. Includes, inherited services and runtime use require separate evidence.

### Link Compose builds to selected Dockerfiles

Add `--include-build-files` after the capture time and supply each Dockerfile alongside any selected secret files. With short-form `build`, the worker looks for the default `Dockerfile` inside the declared context. With long form, an omitted context means the manifest directory, and a relative `dockerfile` is based at the context. A literal absolute recipe path can also match. All matches are against the pinned selection.

```sh
dumbest-security synthetic-compose-lineage EFFECTIVE_AT --include-build-files synthetic-compose.yaml -- ./build/Dockerfile |
  dumbest-security from-format-lineage impact-evidence dockerfile --as-of EFFECTIVE_AT
```

Version 6 records one build status per service. `selected` carries a sample position, `unselected` records a literal path outside the selection, `deferred` covers inline recipes, remote or interpolated contexts, inheritance and unsupported path syntax, and `absent` records a service with no build declaration in the supplied manifest. Path matching establishes the declared link. Format detection independently determines what was observed in the selected file. If a service declares the same file as a build recipe and a secret source, one relationship carries both observations. The shared capture limit is 128 unique workload and file pairs.

Use `from-format-lineage compose-coverage` for the status list or open the capture in the native desktop to see the coverage alongside impact. Save and reopen the version 6 attachment with the same format-lineage commands as version 5.

### Link Dockerfile secret mounts to selected sources

Use `--include-secret-mounts` to capture both build recipe references and the secret mounts declared in those recipes. Supply the manifest, recipes and secret files explicitly.

```sh
dumbest-security synthetic-compose-lineage EFFECTIVE_AT --include-secret-mounts synthetic-compose.yaml -- ./build/Dockerfile ./synthetic-data/selected-key |
  dumbest-security from-format-lineage compose-coverage
```

In the pinned Dockerfile, the worker examines leading `RUN --mount=type=secret` flags for a literal `id` or the basename of a supported literal absolute mount target. It matches that ID to the same service's `build.secrets` declaration, using its literal `target` or the source name when the target is omitted. Every match uses the selected file reached by the source definition. A shared Dockerfile can therefore link the same mount ID to different files for different services.

Version 7 adds mount counts to the existing build secret relationships and records per-service coverage. `undeclared` counts literal mount IDs absent from that service's build declarations. `unavailable_source` counts grants whose definitions fail to resolve to a selected file. Ambiguous grants, interpolated IDs and unsupported mount target syntax contribute to `deferred`. Recipes outside the selection, recipes the detector could not assess and recipes above the 256-mount assessment limit remain unassessed. The scope is the supported static declarations across the supplied Dockerfile stages. Effective build-stage selection and runtime use require separate evidence.

The CLI and desktop report the counts and selected sample positions. The existing catalog commands save and reopen the attachment. To compare mount counts over time, capture both sides with `--include-secret-mounts`. For retained build secret references, the comparison derives count changes when both recipes were assessed.

### Link Compose environment files to services

```sh
dumbest-security synthetic-compose-lineage EFFECTIVE_AT --include-environment-files synthetic-compose.yaml -- ./synthetic-data/service.env |
  dumbest-security from-format-lineage impact-evidence credential-value-literal --as-of EFFECTIVE_AT
```

`--include-environment-files` matches literal service `env_file` declarations against the pinned selection. It supports a single path or a list of paths and `{path, required}` records. Relative paths start at the supplied manifest directory. The report counts unselected required and optional paths separately. Interpolation, parent traversal, inherited services and other record fields contribute to deferred coverage.

The version 8 attachment carries the coverage and selected sample positions. When multiple entries reach one selected file, the relationship is required if any of the entries is required. A file used as both an environment file and a secret or build recipe has one relationship carrying evidence for each use. The detector assesses each selected file independently. Effective environment values and runtime use require separate evidence.

The flag combines with either build option. The selected files, unique references and encoded report remain subject to the existing bounds. Use `from-format-lineage compose-coverage` for the coverage details. For a comparison, capture both sides with the flag and use the same service and target alignment. The CLI and desktop report a change between a required and optional reference.

### Link Compose configuration files to services

```sh
dumbest-security synthetic-compose-lineage EFFECTIVE_AT --include-configs synthetic-compose.yaml -- ./synthetic-data/tls.conf |
  dumbest-security from-format-lineage compose-coverage
```

`--include-configs` matches `services.*.configs` entries to the top-level `configs` map. It supports a short name and a long entry with a literal `source`. A definition's literal `file` is compared with the explicitly selected paths, relative to the manifest directory when needed. The worker counts missing definitions and unselected files separately. External, inline, environment-backed, interpolated and inherited declarations remain deferred. The output describes static references in the supplied manifest.

The version 49 report carries service and file positions and per-service coverage. When several declarations point to the same file from one service, the report records one relationship. A file also used as a secret, recipe or environment file keeps evidence of each role on that relationship. The CLI and desktop report configuration coverage and show the configuration role in paired comparisons. Use the same coverage flags for both captures.

### Link Compose declarations to recorded file versions

Save a scan with `--record-move-evidence` or `capture-formats`. Supply the manifest first and specify the exact scan occurrence and local path for each selected file.

```sh
set -o pipefail
dumbest-security observe-occurrence-compose-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT -- \
  MANIFEST_OCC ./compose.yaml RECIPE_OCC ./Dockerfile SECRET_OCC ./synthetic-secret ENV_OCC ./synthetic.env |
  dumbest-security from-format-lineage compose-coverage
```

The worker checks the recorded versions of the whole selection before reading and again before publishing the report. The version 50 attachment includes service secrets, build grants, selected recipes, secret mounts, service environment files and configuration files. Its coverage includes unresolved declarations. The report carries the original scan and the scan ordinal for every selected sample. Queries can reopen that evidence after the files move and can still read existing version 35 attachments. The report describes static declarations in the selected files.

Save the base report with `put-format` and the attachment with `put-format-lineage` under the same report ID. Transfer it with `export-format-lineage-source` and bind it to the [exact scan stored in PostgreSQL](postgres.md#bind-recorded-format-lineage-to-a-scan).

#### Review declared Compose consumers

Attach a [workload declaration batch](#store-portable-workload-references) to the scan behind the saved report. The review joins declarations for the manifest and files referenced by its services using their original scan ordinals. It retains each file's service positions and roles, even when one file serves several roles or several services. Older recorded Compose reports carry the coverage available when they were produced.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-compose-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-compose-workload-review impact sample.01
```

Impact from `sample.01` includes the services declaring that file, workloads attached directly to the file, and workloads that reach it through the manifest. The service and manifest dependencies apply from the Compose observation date. Set `effective_at` to evaluate the dependency at a chosen date, `known_at` to bound the evidence considered and `references_through` to the stored receipt sequence for repeatable results. A cutoff of zero excludes workload attachments.

Use the `report` query or `dumbest-security-desktop --compose-workload-review` to inspect the portable version 18 review. Active containers and effective runtime mounts require separate evidence. [PostgreSQL review](postgres.md#review-workloads-for-bound-compose-reports)

### Compare Compose secret references across two captures

Export both Compose lineage reports in capture order. Supply one-to-one pairs of service workload ordinals and target sample positions. Service ordinals start at 1. Target positions also start at 1 because position zero is the manifest. The alignment lets a service or target move to a different position in the later capture.

```sh
{
  dumbest-security get-format-lineage DB KEYS domain.synthetic earlier
  dumbest-security get-format-lineage DB KEYS domain.synthetic later
  printf '%s\n' '{"services":[{"earlier":1,"later":2}],"targets":[{"earlier":1,"later":3}]}'
} | dumbest-security compare-compose-lineages changes
```

The result shows references recorded at both dates, references recorded at one date, and unpaired references. A retained reference identifies whether its declared use changed between service, build and both. The result also reports unresolved coverage and compares recorded observations on aligned targets with the usual detector-version and applicability checks. The evidence describes the supplied captures and caller alignment. Runtime use, object identity and equality of secret values require separate evidence.

To compare Dockerfile references alongside secret sources, include build-file coverage in both captures. The comparison reports each side's build status and preserves the Dockerfile and secret roles for retained references. It requires the same build coverage mode on both sides.

Use the `snapshot` query to export the captures and their alignment. Open the export with `from-compose-lineage-comparison changes` or `dumbest-security-desktop --compose-lineage-comparison`. The `earlier` and `later` queries return one original lineage attachment. In the desktop view, **Target observations** opens the recorded evidence for the aligned samples.

Comparing two recorded Compose reports produces a version 2 comparison. Both scan sequence and completion time must increase. The result retains the original scan ordinals alongside the aligned sample positions. Use two recorded reports with the same coverage options for a recorded comparison or two matching standalone reports for the original format.

### Save and reopen a Compose reference comparison

Pipe the comparison snapshot into `put-compose-lineage-comparison DB KEYS domain.synthetic RUN`. Catalog format 25 stores the two original captures and their alignment under the run ID. Identical retries succeed, and conflicting evidence under the same run ID is refused.

```sh
dumbest-security list-compose-lineage-comparisons DB KEYS domain.synthetic
dumbest-security get-compose-lineage-comparison DB KEYS domain.synthetic RUN |
  dumbest-security from-compose-lineage-comparison changes
```

Listing returns up to 16 runs with capture times, reference counts and alignment counts. Supply `next_after` as the exclusive cursor for another page. Encrypted copies and verification include the comparison. Use `copy` to migrate a format 24 catalog while preserving the encrypted source. [PostgreSQL commands](postgres.md#synthetic-compose-reference-comparisons)

### Link systemd credential declarations to selected files

Supply the service fragments first and the candidate files after `--`. All files must be explicit, bounded local inputs. This synthetic example assumes the unit declares an absolute source path identical to the selected candidate's normalized path.

```sh
dumbest-security synthetic-systemd-lineage EFFECTIVE_AT synthetic.service -- ./synthetic-certificate.pem |
  dumbest-security from-format-lineage systemd-coverage
```

The worker closes the checked file descriptors before comparing paths. It matches literal absolute `LoadCredential=` and `LoadCredentialEncrypted=` sources against the selected candidate paths. By default it counts unselected absolute paths separately from deferred declarations such as inherited IDs, imports and specifier expressions. Repeated matches to the same selection produce one declared reference per service. The match uses the supplied fragments and files. Effective configuration and runtime use require separate evidence.

The redacted version 2 projection numbers workloads by service argument position starting at 1. Sample positions start at 0 and include the service fragments followed by the candidate files. The graph uses `synthetic.systemd-credential-path.v1` for the derived references. The projection preserves coverage when there are zero matches.

Pass `--match-credential-ids` after `EFFECTIVE_AT` to also compare literal source IDs with the basenames of the selected candidate files. This is an exact, case-sensitive match. For `LoadCredential=` and `LoadCredentialEncrypted=`, the directive's ID is the source when it omits an explicit source. For exact `ImportCredential=` entries, the source is the name before any rename. Wildcards, specifier expressions and paths requiring escape processing remain deferred. A name with multiple selected candidates contributes to the ambiguous count. An absolute path match takes precedence when both forms reach the same file.

The opt-in version 3 projection adds per-service unmatched and ambiguous name counts and the positions of inferred bindings. The graph uses `synthetic.systemd-credential-name.v1` and inferred confidence for a unique candidate found by name. `systemd-coverage` reports these counts and positions. The projection keeps source IDs and paths inside the worker.

The same projection supports `from-format-lineage impact-evidence LABEL --as-of EFFECTIVE_AT` and the desktop's `--format-lineage` input. To save it, use `from-format-lineage snapshot` to extract the exact base report through an anonymous pipe into `put-format`. Save the full projection with `put-format-lineage` under that same run ID. SQLCipher and the isolated PostgreSQL broker use the existing format and lineage collections.

#### Include selected systemd environment files

```sh
dumbest-security synthetic-systemd-lineage EFFECTIVE_AT --include-environment-files synthetic.service -- ./synthetic.env |
  dumbest-security from-format-lineage systemd-coverage
```

The opt-in version 4 projection compares literal absolute `EnvironmentFile=` paths with the explicitly selected files. A leading `-` marks the target optional. A blank assignment clears earlier environment-file entries and their coverage within the fragment. If the same file has optional and required declarations after that reset, the required declaration takes precedence. Relative paths, wildcard expressions, quoting, whitespace and specifiers are counted as deferred.

`systemd-coverage` reports unmatched required and optional paths, deferred declarations and matched positions. When both a credential directive and an environment-file directive refer to the same file, a single declared relationship carries evidence for both. The environment-file declaration establishes a path reference even when the credential directive matches by name. Add `--match-credential-ids` alongside the environment-file option to include that name evidence. The graph describes file references in the supplied fragments. Effective configuration and the environment of running services require separate evidence.

Detector rule 20 parses the selected files that the surviving `EnvironmentFile=` declarations reach. The format label `systemd-environment-file` identifies that context. The projection records empty or literal values for credential-shaped variable names, using the last assignment to each name within its own file. Search these observations with `from-format-lineage find-evidence`, or use them to trace workloads with `impact-evidence credential-value-literal --as-of EFFECTIVE_AT`. Invalid or over-budget content retains the path reference and reports `malformed` or `document-limit` as its format. [Environment-file syntax and limits](file-profiles.md#classify-selected-systemd-environment-files)

### Link systemd declarations to recorded file versions

Save a scan with `--record-move-evidence` or `capture-formats`. Supply the unit occurrences and paths first, followed by a second separator and any selected target occurrences and paths.

```sh
set -o pipefail
dumbest-security observe-occurrence-systemd-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT -- \
  UNIT_OCC ./synthetic.service -- CREDENTIAL_OCC ./synthetic-credential ENV_OCC ./synthetic.env |
  dumbest-security from-format-lineage systemd-coverage
```

The version 36 report includes selected absolute credential sources and required or optional environment-file references, with a saved scan ordinal for every unit and target sample. Use `--match-credential-ids` before the first separator to include inferred name candidates and their ambiguity counts. The worker checks every selected version against the recorded scan before reading. The report can be reopened after the files move.

Save the base report under the same ID as the `put-format-lineage` attachment. Use `export-format-lineage-source` to [bind it to the same scan in PostgreSQL](postgres.md#bind-recorded-format-lineage-to-a-scan).

### Trace workloads through recorded systemd unit fragments

Attach [workload declarations](#store-portable-workload-references) to the scan behind the saved systemd lineage report. Use the original scan ordinal of a unit fragment or a selected target file in each declaration. The review shows all selected unit fragments and the files they reference, with the original unit and target ordinals, each file role and the visible declarations.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-systemd-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-systemd-workload-review impact sample.01
```

Use the `report` query to find a file's sample number. Impact follows a target through the unit fragment to workloads declared for that fragment. It also shows direct declarations for the target. An exact filename candidate retains inferred confidence where it is the only evidence for a reference.

The `effective_at` and `known_at` dates default to the lineage observation time. An effective date before that observation withholds the unit's file references and still evaluates independent workload declarations. Set `references_through` to repeat the query at a previous receipt cutoff. Use cutoff zero to inspect unit references before workload declarations were attached. The portable review opens in `dumbest-security-desktop --systemd-workload-review`. The review describes static configuration and declared consumers. [PostgreSQL replay](postgres.md#review-workloads-for-bound-systemd-reports)

[Join a verified X.509 path](pki.md#trace-verified-certificates-through-recorded-systemd-units) to start the impact query from the certificate.

### Compare systemd references across two captures

Export the earlier and later reports in that order. Supply one-to-one pairs of zero-based sample positions for services and target files. These pairs record the operator's alignment when argument order changes or the files are stored under different local names.

```sh
{
  dumbest-security get-format-lineage DB KEYS domain.synthetic earlier
  dumbest-security get-format-lineage DB KEYS domain.synthetic later
  printf '%s\n' '{"services":[{"earlier":0,"later":0}],"targets":[{"earlier":1,"later":2},{"earlier":2,"later":1}]}'
} | dumbest-security compare-systemd-lineages changes
```

For aligned services and targets, the result records whether the reference appears in both captures or at just one date. References with unpaired positions retain their own rows. Each endpoint reports its unselected paths and deferred declarations. Name-matching endpoints also carry name resolution counts and identify references found by name. Version 4 endpoints carry environment-file coverage and mark required or optional files on each recorded position. The same aligned reference can have different evidence on either date. Runtime use, object identity and credential equality require separate evidence.

The `target_evidence` list compares the recorded observations of each aligned file pair that has a reference on either date. The result includes one entry per file pair, even when several services refer to it. When both captures use the same detector rule version, each entry lists shared and unilateral observations. Unilateral credential evidence records whether the other sample yielded no match or was unassessed. When detector versions differ, the entry shows each capture's observations and reports the comparison as `different_detector_rules`. These entries compare recorded labels. Changes to particular variable names or values require separate evidence.

Use `compare-systemd-lineages snapshot` to pass the paired report to `dumbest-security-desktop --systemd-lineage-comparison` or `from-systemd-lineage-comparison changes`. The `earlier` and `later` queries export one original lineage report for deeper inspection. The same alignment can be replayed against the two reports exported from PostgreSQL.

In the desktop comparison, use **Target observations** on a reference row to inspect the paired samples. Select **Back to references** to return to the service list. Both catalogs store the original two captures and alignment. The CLI and desktop derive the target observations when opening a saved comparison.

Two recorded systemd reports produce a version 2 comparison. Both scan sequence and completion time must increase. Each side shows the original unit and target scan ordinals alongside the aligned sample positions. A retained reference indicates whether its recorded role changed, including required to optional environment use and a change in name matching. Two standalone reports continue to produce the original comparison format.

### Save and reopen a systemd reference comparison

Pipe the paired export into `put-systemd-lineage-comparison DB KEYS domain.synthetic RUN`. Catalog format 24 stores both redacted captures and their alignment together under the comparison's run ID. An identical retry succeeds. Reusing the run ID for a different comparison is refused.

```sh
dumbest-security list-systemd-lineage-comparisons DB KEYS domain.synthetic
dumbest-security get-systemd-lineage-comparison DB KEYS domain.synthetic RUN |
  dumbest-security from-systemd-lineage-comparison changes
```

Listing returns up to 16 runs with capture times, reference counts and alignment counts. Supply `next_after` as the exclusive cursor for another page. Reopening derives the results from the saved evidence, including when a source capture is absent from the current catalog. The desktop can open the same export with `--systemd-lineage-comparison`. `verify` and encrypted `copy` check the canonical stored comparison. Use `copy` to upgrade an existing catalog and preserve the encrypted source. [PostgreSQL commands](postgres.md#synthetic-systemd-reference-comparisons)

### Link kubeconfig contexts to selected files

Supply a synthetic kubeconfig first and explicitly select up to 63 candidate files. Each input must fit in 8 KiB. Relative declarations resolve from the configuration's directory. The worker matches paths against the pinned selection and defers variables, traversal, home-directory shortcuts and wildcards. It refuses duplicate entry names within a collection.

~~~sh
set -o pipefail
dumbest-security synthetic-kubeconfig-lineage 2099-06-03T00:00:00Z "$fixture_dir/kube-config" -- \
  "$fixture_dir/ca.pem" "$fixture_dir/client-key.pem" |
  dumbest-security from-format-lineage kubeconfig-coverage
~~~

Version 11 keeps the input order of clusters, users and contexts. Each context shows the positions of its named cluster and user, a missing definition or an unset reference. The report covers certificate authority, client certificate, client key and token file settings. Nonblank inline certificate or key data supersedes its file setting. Selected files can support several roles on one graph edge per context. Settings from unreferenced definitions stay visible in coverage. Contexts with no matched file have no edge. Names, file paths and inline values stay inside the worker.

Save the base snapshot with `from-format-lineage snapshot` and archive the projection with `put-format-lineage` under the same report ID. Use `impact-evidence` to evaluate references by a sample label. In the native `--format-lineage` view, open **Evidence impact**, expand **Context file references** and select a sample to follow its lineage.

### Link kubeconfig contexts to recorded file versions

Save the source scan with `scan --record-move-evidence --save`. Supply the original occurrence IDs with the configuration first. This example assumes that the scan assigned ordinals 0, 1 and 2 to the CA, key and configuration respectively.

~~~sh
set -o pipefail
dumbest-security observe-occurrence-kubeconfig-lineage "$catalog_dir" "$key_dir" domain.synthetic kube-scan \
  2099-06-03T00:00:00Z -- occ.00002 "$fixture_dir/kube-config" \
  occ.00000 "$fixture_dir/ca.pem" occ.00001 "$fixture_dir/client-key.pem" |
  dumbest-security from-format-lineage kubeconfig-coverage
~~~

Version 12 adds the original capture and occurrence ordinals in selection order. The worker checks the selected versions against the catalog and checks the pinned files again after reading. Once both the base snapshot and attachment are stored, `export-format-lineage-source` packages the same redacted source scan for explicit import. The saved report can be reopened after the source files change. [Import and replay in PostgreSQL](postgres.md#bind-recorded-format-lineage-to-a-scan)

### Review declared consumers of recorded kubeconfig files

Attach a synthetic declaration batch to the original tracked scan with [`put-lineage`](#store-portable-workload-references). The review joins declarations for the kubeconfig and the files matched by its contexts using the original occurrence ordinals. Each file row includes its context positions and roles. A file selected only for an unused definition remains visible in kubeconfig coverage and has no workload review row.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"effective_at":"2099-06-03T00:00:00Z","known_at":"2099-06-04T00:00:00Z"}' |
  dumbest-security review-kubeconfig-workloads "$catalog_dir" "$key_dir" domain.synthetic kube-report --snapshot |
  dumbest-security from-kubeconfig-workload-review report
~~~

Both dates default to the kubeconfig observation. Set `references_through` to replay the journal at an earlier receipt cutoff. A cutoff of zero selects an empty history. The effective date determines which declaration intervals apply. The knowledge date determines which observations were available. Evaluations before the kubeconfig observation keep the applicable file declarations and omit the context edges.

The sealed reader also supports graph queries such as `from-kubeconfig-workload-review lineage sample.01`. Use `dumbest-security-desktop --kubeconfig-workload-review` on the same anonymous snapshot pipe to open file and workload lineage. The report describes declared references and static context settings. Runtime use remains unverified. [PostgreSQL replay](postgres.md#review-workloads-for-bound-kubeconfig-reports)

### Link Maven servers to recorded key files

Select one synthetic Maven settings file, followed by up to 63 candidate files. Each input must fit in 8 KiB. The worker matches each direct server `privateKey` declaration against the explicitly selected paths. Supply `--base ABS_DIR` to interpret relative paths. Relative paths without a base, property expressions, traversal, home directory shortcuts and wildcard forms are deferred.

~~~sh
set -o pipefail
dumbest-security synthetic-maven-lineage 2099-06-03T00:00:00Z --base "$fixture_dir" \
  "$fixture_dir/settings.xml" -- "$fixture_dir/key.pem" |
  dumbest-security from-format-lineage maven-coverage
~~~

Version 13 records the number of server entries and each key setting by its one-based server position. A setting can point to a selected sample, remain outside the selection, be deferred or be empty. Multiple server entries can declare the same selected key. Account names, key paths and values stay in the worker. The graph describes file declarations by position. Maven execution, repository identity and runtime key use require separate evidence.

For a tracked scan, select the exact original occurrences with the configuration first. Version 14 carries the capture and positions in selection order.

~~~sh
set -o pipefail
dumbest-security observe-occurrence-maven-lineage "$catalog_dir" "$key_dir" domain.synthetic maven-scan \
  2099-06-03T00:00:00Z --base "$fixture_dir" -- \
  occ.00001 "$fixture_dir/settings.xml" occ.00000 "$fixture_dir/key.pem" |
  dumbest-security from-format-lineage maven-coverage
~~~

Store the base snapshot with `put-format` and the attachment with `put-format-lineage` under the same report ID. The archived report opens after changes to the source files. In the native `--format-lineage` view, open **Evidence impact** and expand **Server key files**. [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan)

### Review declared consumers of recorded Maven files

Attach declarations to the original tracked scan with `put-lineage`. The review joins declarations for the settings file and matched key files by their original occurrence positions. Files selected without a matched declaration stay outside the review. The requested effective date, knowledge date and receipt cutoff control which declarations are visible.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-maven-workloads "$catalog_dir" "$key_dir" domain.synthetic maven-report --snapshot |
  dumbest-security from-maven-workload-review report
~~~

The same snapshot opens in `dumbest-security-desktop --maven-workload-review`. Both readers can show the supporting server positions and the lineage of a declared workload. Use an explicit workload alignment to compare the Maven format or credential shape evidence across two tracked captures. [Capture impact comparison](#compare-impact-across-two-captures)

### Trace declared AWS source profiles

Select synthetic credentials and configuration files explicitly. The sealed worker reads the selection and resolves each `source_profile` declaration by exact name against the sections in those files. Profile identifiers such as `aws.profile.003` use the file order and section order within that selection. File paths and profile names stay in the sealed worker.

```sh
set -o pipefail
dumbest-security synthetic-aws-profile-lineage 2026-03-01T00:00:00Z \
  fixtures/aws-shared-profile-v1 -- fixtures/aws-source-profiles-v1 fixtures/aws-profile-region-v1 |
  dumbest-security from-format-lineage aws-profile-coverage
```

The report keeps matched, missing, ambiguous, empty and deferred references distinct. A name defined in multiple selected files remains ambiguous. A selected file with only profile settings such as `region` can supply a target section when another selected file carries AWS profile evidence. The report lists the members of each declared cycle, including self-references. The graph links profiles to their defining files and adds declared edges for matched references between distinct profiles. It describes the supplied declarations. AWS provider precedence and runtime identity require separate evidence. A projection accepts up to 64 selected files and 128 profile sections in total.

Pipe the same export to `dumbest-security from-format-lineage impact aws.profile.000` to see profiles that depend on the first profile in the selection. Use `dumbest-security-desktop --format-lineage` to browse the profile edges and their resolution states in the native window.

For a tracked synthetic scan, `observe-occurrence-aws-profile-lineage ABS_DIR KEY_DIR domain.synthetic RUN RFC3339 -- OCC PATH [OCC PATH ...]` verifies the selected occurrence versions before emitting the same graph with their capture positions. Use `from-format-lineage snapshot` and `put-format` to store the base snapshot. Attach the original projection under the same report ID with `put-format-lineage`. The recorded form uses the existing [`export-format-lineage-source`](postgres.md#bind-recorded-format-lineage-to-a-scan) workflow for authorized synthetic PostgreSQL catalogs.

#### Review declared consumers of recorded AWS profile files

Save the recorded AWS report and its base snapshot under the same report ID. Attach the declared workload references to the original scan capture. The review joins the report's selected files to that capture and one visible declaration receipt. The file rows show the original occurrence positions, the opaque profiles defined there and the declarations visible at the requested dates.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-aws-profile-workloads DB KEYS domain.synthetic aws-report --snapshot |
  dumbest-security from-aws-profile-workload-review report
```

An optional `references_through` pins the declaration journal cutoff. The `effective_at` and `known_at` timestamps default to the report's observation date. The graph withholds profile links before that observation date. Workload edges point to file samples. Establishing use of an individual AWS profile requires separate evidence.

Use the same review with `from-aws-profile-workload-review impact sample.00` to see declarations that depend on the first file, or with `dumbest-security-desktop --aws-profile-workload-review` to browse file positions and workload lineage. [PostgreSQL review](postgres.md#review-workloads-for-bound-aws-profile-reports)

#### Compare source profiles across captures

Provide the earlier and later AWS lineage records, followed by an alignment of zero-based profile positions. An alignment pairs each position with at most one position in the other capture. An empty alignment lists both captures' profiles without forming pairs. The report lists any unpaired positions and shows the declared target, resolution state and cycle membership at each date.

```sh
set -euo pipefail
{
  dumbest-security synthetic-aws-profile-lineage 2026-03-01T00:00:00Z \
    fixtures/aws-shared-profile-v1 -- fixtures/aws-source-profiles-v1 fixtures/aws-profile-region-v1
  dumbest-security synthetic-aws-profile-lineage 2026-03-02T00:00:00Z \
    fixtures/aws-shared-profile-v1 -- fixtures/aws-source-profiles-later-v1 fixtures/aws-profile-region-v1
  cat fixtures/aws-profile-alignment-v1.json
} | dumbest-security compare-aws-profile-lineages |
  dumbest-security from-aws-profile-comparison
```

A source is retained when the alignment pairs the two selected targets. It is redirected when an explicit target pair establishes that the selected targets differ. A change from an unselected source to a selected source is reported as a resolution change. When neither target is paired, the comparison leaves the correspondence open. Repeated unresolved states preserve the observed states without establishing target identity.

Use the same comparison with `from-aws-profile-comparison impact earlier.aws.profile.000` or `from-aws-profile-comparison impact later.aws.profile.000`. Both views use their own capture graph. The native `--aws-profile-comparison` mode displays both sides and opens the selected profile's lineage. You can also supply two saved captures by streaming their `get-format-lineage` outputs in capture order before the alignment.

### Archive an AWS profile comparison

Use a format 37 catalog. The `copy` command migrates an older encrypted catalog into a verified destination. Save each capture's base snapshot with `put-format` and attach the AWS profile lineage report with `put-format-lineage` under the same report ID. Supply the two format report IDs in capture order. The alignment uses the same zero-based profile positions as the offline comparison.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"aws-a","later":"aws-b","alignment":{"profiles":[{"earlier":0,"later":0}]}}' |
  dumbest-security save-aws-profile-comparison DB KEYS domain.synthetic aws-review

dumbest-security list-aws-profile-comparisons DB KEYS domain.synthetic
dumbest-security get-aws-profile-comparison DB KEYS domain.synthetic aws-review |
  dumbest-security-desktop --aws-profile-comparison
```

An identical retry uses the same two reports and normalized alignment. Reusing the archive ID with different bindings or positions is refused. Reopening checks both ordered report IDs, their exact AWS profile observations and their base snapshots. Listing returns up to four summaries in catalog ID order. Pass `next_after` as the next command's last argument. The same source checks apply to the page and its continuation row, catalog verification and verified copy. [PostgreSQL archive](postgres.md#archive-an-aws-profile-comparison)

### Link GnuPG keyring and trust database declarations to selected files

Supply a synthetic GnuPG option file first, followed by its explicitly selected file candidates. The worker recognizes `keyring`, `primary-keyring` and `trustdb-name`. Absolute paths and simple filenames resolved under an explicitly supplied `--home ABS_DIR` can match the selection. Relative paths with directory components, tildes and special path syntax are deferred. The worker does not infer a home directory or open a file indicated by a declaration.

```sh
set -o pipefail
dumbest-security synthetic-gnupg-lineage 2026-03-01T00:00:00Z --home "$PWD/fixtures" \
  fixtures/gnupg-keyring-references-v1 -- fixtures/openpgp-keybox-v1.kbx |
  dumbest-security from-format-lineage gnupg-coverage
```

Version 23 lists the three roles with numeric sample positions and a selected, outside-selection or deferred state. Repeated declarations for the same role and target share one graph edge. An observed `no-keyring` setting withholds keyring edges while retaining the declarations in coverage. The graph describes file declarations and the format observed at each selected target. Key identity and active GnuPG settings require separate evidence.

Use `from-format-lineage lineage sample.00` to trace the outgoing declarations from the configuration file, or `dumbest-security-desktop --format-lineage` to inspect the file roles and follow matched positions.

For a tracked synthetic scan, supply the original occurrence and path pairs with the configuration first:

```sh
dumbest-security observe-occurrence-gnupg-lineage DB KEYS domain.synthetic RUN \
  2026-03-01T00:00:00Z --home "$PWD/fixtures" -- \
  CONFIG_OCC fixtures/gnupg-keyring-references-v1 KEYBOX_OCC fixtures/openpgp-keybox-v1.kbx |
  dumbest-security from-format-lineage gnupg-coverage
```

Version 24 retains the original scan capture and occurrence positions. Save its base snapshot using `from-format-lineage snapshot` and `put-format`, then attach the original lineage with `put-format-lineage` under the same report ID. [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan)

#### Review public keys in declared GnuPG keyrings

Save a [recorded OpenPGP inventory](openpgp.md#inventory-keys-at-recorded-file-occurrences) for the selected public keyrings from the same tracked scan. In this example, `gpg-files` is the recorded format lineage report and `gpg-keys` is the OpenPGP inventory.

```sh
set -o pipefail
dumbest-security review-gnupg-keyrings DB KEYS domain.synthetic gpg-files gpg-keys report
dumbest-security review-gnupg-keyrings DB KEYS domain.synthetic gpg-files gpg-keys snapshot |
  dumbest-security from-gnupg-keyrings lineage sample.00
dumbest-security review-gnupg-keyrings DB KEYS domain.synthetic gpg-files gpg-keys snapshot |
  dumbest-security-desktop --gnupg-keyring-review
```

The review matches original scan ordinals for selected `keyring` and `primary-keyring` declarations. A Keybox header requires a Keybox inventory, and a binary OpenPGP public-key header requires a binary inventory. The report shows a coverage status for selected keyrings without a compatible inventory. With `no-keyring`, keyring declarations remain visible in the report and the review produces no keyring rows. Trust database declarations remain file references.

The graph uses declared relationships to the public-key packet observations. Each relationship becomes visible once both the format and the inventory observations are available. Key and entry IDs are local to the review. Original packet, record and scan positions remain available. The review describes recorded public-key presence and static declarations. [GnuPG ownertrust review](openpgp.md#review-declared-gnupg-ownertrust) uses a separate explicit export. The portable snapshot carries both redacted reports over an anonymous pipe. [PostgreSQL replay](postgres.md#review-gnupg-keyrings)

#### Compare declared GnuPG keyrings across captures

Save a GnuPG format lineage report for each of two tracked scans. Create a version 5 [recorded OpenPGP comparison](openpgp.md#compare-openpgp-keys-across-recorded-file-captures) from the same scans and store it as `gpg-key-pair`. Both GnuPG format observation times must increase, and the later observation must be at or before the key comparison time.

```sh
set -o pipefail
dumbest-security compare-gnupg-keyrings DB KEYS domain.synthetic gpg-earlier gpg-later gpg-key-pair report
dumbest-security compare-gnupg-keyrings DB KEYS domain.synthetic gpg-earlier gpg-later gpg-key-pair snapshot |
  dumbest-security from-gnupg-keyring-comparison impact key.00
dumbest-security compare-gnupg-keyrings DB KEYS domain.synthetic gpg-earlier gpg-later gpg-key-pair snapshot |
  dumbest-security-desktop --gnupg-keyring-comparison
```

The comparison restricts each inventory to compatible keyrings declared in that capture. It groups keys using the recorded exact packet matches. It reports keys observed in both reviewed selections or in one selection, with separate coverage states and original file and packet positions. A one-sided observation may reflect selection or coverage. Rotation and removal require separate evidence. In the graph, `earlier.sample.00` and `later.sample.00` refer to their respective configuration observations.

The offline reader can also compose the comparison from three compact projections on an anonymous pipe, ordered earlier format lineage, later format lineage and the version 5 OpenPGP pair. This supports replay of already exported synthetic reports.

```sh
cat EARLIER_FORMAT_JSON LATER_FORMAT_JSON OPENPGP_PAIR_JSON |
  dumbest-security from-gnupg-keyring-comparison --records report
```

Each input record is one JSON line. Use `--records snapshot` with an anonymous output pipe to open the result in the native desktop. [Archive both source bindings in PostgreSQL](postgres.md#compare-gnupg-keyrings-across-archived-scans).

#### Archive a GnuPG keyring comparison

Use a format 38 catalog with the two recorded configuration reports and the version 5 key pair already saved. The archive ID names the completed comparison.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier_configuration":"gpg-earlier","later_configuration":"gpg-later","key_pair":"gpg-key-pair"}' |
  dumbest-security save-gnupg-keyring-comparison DB KEYS domain.synthetic gpg-review
dumbest-security list-gnupg-keyring-comparisons DB KEYS domain.synthetic
dumbest-security get-gnupg-keyring-comparison DB KEYS domain.synthetic gpg-review |
  dumbest-security from-gnupg-keyring-comparison impact key.00
```

Saving pins the three report IDs, the two ordered scan IDs and the canonical comparison in one transaction. An identical retry succeeds. A conflicting archive ID is refused. Reopening, listing and catalog verification check the saved evidence against the same source records. Pages contain up to four reviews in archive ID order. Pass `next_after` as the final list argument to continue. The export can also open in the native desktop with `--gnupg-keyring-comparison`. [PostgreSQL archive](postgres.md#archive-a-gnupg-keyring-comparison)

### Archive GnuPG ownertrust from a recorded capture

Save a synthetic scan with `scan --record-move-evidence --save` and use a format 39 catalog. Select the keyring occurrence and its path first, followed by the ownertrust export occurrence and its path. This example assumes the scan recorded `a-pubring.kbx` and `b-ownertrust.txt` in that order. The observation time must be on or after capture completion.

```sh
set -o pipefail
dumbest-security observe-occurrence-gnupg-ownertrust DB KEYS domain.synthetic trust-scan \
  2099-06-03T00:00:00Z trust-review -- \
  occ.00000 "$fixture_dir/a-pubring.kbx" occ.00001 "$fixture_dir/b-ownertrust.txt"
dumbest-security get-gnupg-ownertrust DB KEYS domain.synthetic trust-review report
dumbest-security get-gnupg-ownertrust DB KEYS domain.synthetic trust-review snapshot |
  dumbest-security from-gnupg-ownertrust lineage ownertrust.000
dumbest-security get-gnupg-ownertrust DB KEYS domain.synthetic trust-review snapshot |
  dumbest-security-desktop --gnupg-ownertrust
```

The catalog approves both tracked file versions before the sealed worker reads the selection. The worker checks the versions again after reading. Saving checks both positions and versions in the write transaction and records the redacted review under the supplied archive ID. An identical retry succeeds when both source versions still match. A conflicting review under that ID is refused. Reopening verifies the archived binding to the original capture and needs only the catalog and its key.

The version 2 projection includes the capture metadata and two positions in addition to the version 1 review. Its graph links packets to the keyring and declarations to the export at the review time. It keeps file paths, file-version tags, fingerprints and source bytes inside their local trust boundaries. [Ownertrust format and interpretation](openpgp.md#review-declared-gnupg-ownertrust)

Use `get-gnupg-ownertrust DB KEYS domain.synthetic ARCHIVE source SCAN_NUMBER` to export the verified review with its exact redacted scan for the [isolated PostgreSQL broker](postgres.md#archive-a-recorded-gnupg-ownertrust-review).

### Compare recorded GnuPG ownertrust

Use two captures saved with `scan --record-move-evidence --save`. Select a keyring and an export from each capture by their original occurrence and path. The observation dates must follow their respective captures, and both captures and observations must be in chronological order. A shared path can be used on both sides when its tracked version matches both captures.

```sh
set -o pipefail
dumbest-security compare-occurrence-gnupg-ownertrust DB KEYS domain.synthetic \
  early-scan 2099-06-03T00:00:00Z late-scan 2099-06-04T00:00:00Z 2099-06-05T00:00:00Z snapshot -- \
  occ.00000 "$earlier_keyring" occ.00001 "$earlier_export" -- \
  occ.00000 "$later_keyring" occ.00001 "$later_export" |
  dumbest-security from-gnupg-ownertrust-comparison lineage key.00
```

The catalog verifies all four selected positions and versions in one read transaction before approving the worker. The worker rechecks them after reading. The report and its portable snapshot retain both captures and the two origin occurrences on each side. The [comparison semantics](openpgp.md#compare-declared-ownertrust-across-two-captures) apply to the observed exports. The selected file versions must still be readable when creating the comparison.

### Archive a recorded GnuPG ownertrust comparison

In a format 40 catalog, use `save ARCHIVE` in place of `snapshot` when comparing the selected files. The write checks the same four approved versions against the catalog and records the comparison with both ordered scan IDs and all four positions in one transaction. An identical retry succeeds while the source versions are available. An archive ID already bound to different evidence is refused.

```sh
set -o pipefail
dumbest-security compare-occurrence-gnupg-ownertrust DB KEYS domain.synthetic \
  early-scan 2099-06-03T00:00:00Z late-scan 2099-06-04T00:00:00Z 2099-06-05T00:00:00Z \
  save trust-comparison -- \
  occ.00000 "$earlier_keyring" occ.00001 "$earlier_export" -- \
  occ.00000 "$later_keyring" occ.00001 "$later_export"
dumbest-security list-gnupg-ownertrust-comparisons DB KEYS domain.synthetic
dumbest-security get-gnupg-ownertrust-comparison DB KEYS domain.synthetic trust-comparison report
dumbest-security get-gnupg-ownertrust-comparison DB KEYS domain.synthetic trust-comparison snapshot |
  dumbest-security-desktop --gnupg-ownertrust-comparison
```

Reopening uses the original binding in the catalog even after the input files change. `verify` and verified encrypted copies check the same binding and reject inconsistent archive rows. The archive retains redacted observations and batch-local equality. File paths and protected version tags stay in the local catalog's existing storage.

The list returns up to four validated summaries in case-sensitive archive ID order. Each summary contains the two capture sequences, their observation dates, the comparison date and counts for changed, unchanged and one-sided declarations. Pass the returned `next_after` as the final argument to resume strictly after that archive. The command checks the first archive beyond the page before emitting a continuation. A catalog older than format 40 returns an empty page.

Use the `source EARLIER_SCAN_NUMBER LATER_SCAN_NUMBER` output mode to export the archived comparison with both path-free scan projections for the [isolated PostgreSQL broker](postgres.md#archive-a-gnupg-ownertrust-comparison).

### Link pip TLS settings to selected files

Select one synthetic pip configuration recognized by rule 28 and up to 63 candidate files of at most 8 KiB each. The worker matches `cert` (CA bundle) and `client-cert` (client certificate bundle) against that selection. Supply `--base ABS_DIR` with the intended pip working directory for relative paths. Relative paths without a base, parent-directory components, home shortcuts, glob patterns, variables and multiline settings are deferred. [Format rule](file-profiles.md#detect-python-package-registry-settings)

~~~sh
set -o pipefail
dumbest-security synthetic-pip-tls-lineage 2099-06-03T00:00:00Z --base "$fixture_dir" \
  "$fixture_dir/pip.conf" -- "$fixture_dir/ca.pem" "$fixture_dir/client.pem" |
  dumbest-security from-format-lineage pip-tls-coverage
~~~

Version 15 carries the settings by section (`global`, `install`, `download`, `wheel`, `index`, `list`). Missing settings are omitted. Each present setting is selected, unselected, deferred or empty. Two roles pointing to one file in the same section share one graph edge and retain both roles in coverage. Section declarations are static evidence. Runtime option precedence, actual TLS use and the validity of the supplied certificates require separate evidence.

The recorded workflow requires a scan saved with `--record-move-evidence`. Supply the original occurrence and path pairs with the configuration first. This example assumes the scan recorded `ca.pem`, `client.pem` and `pip.conf` in that order.

~~~sh
set -o pipefail
dumbest-security observe-occurrence-pip-tls-lineage "$catalog_dir" "$key_dir" domain.synthetic pip-scan \
  2099-06-03T00:00:00Z --base "$fixture_dir" -- \
  occ.00002 "$fixture_dir/pip.conf" occ.00000 "$fixture_dir/ca.pem" occ.00001 "$fixture_dir/client.pem" |
  dumbest-security from-format-lineage pip-tls-coverage
~~~

Version 16 retains the original scan positions in selection order. To archive it, save its base snapshot using `from-format-lineage snapshot` and `put-format`, then attach the original report with `put-format-lineage` under the same report ID. The archived report opens after changes to the source files. In the native `--format-lineage` view, open **Evidence impact** and expand **pip TLS files**. [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan)

### Link Git credential helpers to selected store files

Select one synthetic Git configuration fragment and up to 63 related files. The sealed worker reads the fragment as text. It records `credential.helper` declarations in file order, with separate labels for unscoped and URL-scoped sections. Coverage records resets, other helper declarations and whether any include paths were declared.

```sh
set -o pipefail
dumbest-security synthetic-git-credential-lineage 2026-03-01T00:00:00Z \
  --base "$fixture_dir" "$fixture_dir/config" -- "$fixture_dir/credentials" |
  dumbest-security from-format-lineage git-credential-coverage
```

An absolute literal `store --file` path can match directly. A relative path uses `--base` as its working directory. A literal outside the selection is unselected. The implicit store locations, unsupported arguments and paths that need expansion are deferred. Matching uses the declared pathname. The [format observation](file-profiles.md#recognize-http-credential-url-lists) of the selected file is recorded independently. Helper names other than `store`, include paths, URL scopes, credential values and file paths stay inside the worker. Configuration precedence, include expansion, URL matching and runtime helper use require separate evidence.

Version 45 uses one-based helper positions and zero-based sample positions. Run `from-format-lineage impact sample.01` to see which helper declarations refer to the first selected candidate file. The same report opens with `dumbest-security-desktop --format-lineage`.

For version-checked evidence, supply the configuration occurrence first and each related file's occurrence and path from a scan saved with `--record-move-evidence`.

```sh
set -o pipefail
dumbest-security observe-occurrence-git-credential-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT \
  --base BASE -- CONFIG_OCC CONFIG STORE_OCC STORE |
  tee PRIVATE_REPORT_JSON |
  dumbest-security from-format-lineage snapshot |
  dumbest-security put-format DB KEYS domain.synthetic REPORT
cat PRIVATE_REPORT_JSON |
  dumbest-security put-format-lineage DB KEYS domain.synthetic REPORT
```

Version 46 retains the scan ordinals in selection order. Reopen it with `get-format-lineage` or use the [PostgreSQL transfer contract](postgres.md#bind-recorded-format-lineage-to-a-scan).

### Trace declared Ansible Vault password sources

Select one synthetic Ansible configuration and the files you want to relate to its Vault settings. The reader accepts a single-line `vault_password_file` and a comma-separated `vault_identity_list` under `[defaults]`. Supply `--base` to resolve relative paths against the selected files.

```sh
set -o pipefail
dumbest-security synthetic-ansible-vault-lineage 2026-03-01T00:00:00Z \
  --base "$fixture_dir" "$fixture_dir/ansible.cfg" -- \
  "$fixture_dir/password-source" "$fixture_dir/inventory.vault" |
  dumbest-security from-format-lineage ansible-vault-coverage
```

The report lists each declared password source and the selected files whose valid version 1.2 Vault headers carry the same identity label. Headers may come from standalone Vault files or embedded `!vault` values in a validated YAML document. A file contributes one position per matching declaration, even if several values have the same label. Different labels in one YAML file can match different declarations. The default password-file setting has no identity label and remains a separate declaration. A label match records the configured relationship. Password verification, configuration precedence and the source used at runtime require separate evidence. Paths, labels and file contents stay in the sealed worker. Interactive prompts and indirect sources are deferred, and the worker leaves executable password sources inert.

Version 47 carries the static evidence. Use `from-format-lineage impact sample.02` to inspect the declarations for the second selected related file, or open the snapshot with `dumbest-security-desktop --format-lineage`. For version 48, use `observe-occurrence-ansible-vault-lineage` with the configuration first and the occurrence and path of each selected file from a saved scan with move evidence. The report retains the original scan positions. Save and reopen it using the same snapshot and lineage commands as for Git. [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan)

#### Trace declared workloads through Ansible Vault settings

Attach a [workload declaration batch](#store-portable-workload-references) to the scan behind the recorded Ansible Vault report. The review joins declarations for the configuration, selected password sources and files with matching Vault labels at their saved ordinals. It lists each declaration position and file role, distinguishing a standalone envelope from Vault values in YAML.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-ansible-vault-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-ansible-vault-workload-review impact sample.01
```

In this example, `sample.01` is the first related file. For a selected password source, impact can reach workloads through the configuration's file reference or through an inferred dependency from a file with a matching Vault label. The portable version 12 review retains the declaration cutoff and the effective and knowledge dates. It evaluates the inferred links from the date of the format observation. Use `dumbest-security-desktop --ansible-vault-workload-review` to inspect the same evidence. [PostgreSQL review](postgres.md#review-workloads-for-bound-ansible-vault-reports)

#### Trace declared workloads through Git credential helpers

Attach a [workload declaration batch](#store-portable-workload-references) to the scan behind the saved report. The review joins declarations for the configuration and linked store files at their recorded ordinals. If several helper declarations point to the same file, the review shows each position and scope under one file row.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-git-credential-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-git-credential-workload-review impact sample.01
```

Impact includes workloads declared for the store and workloads that reach it through the configuration. The route through the configuration applies from the helper observation date. Set `effective_at` to evaluate an earlier interval and `known_at` to bound the evidence considered. Both default to the report's observation date. Pass the saved `references_through` cutoff to replay the same receipt prefix. A cutoff of zero shows the review before any workload attachments.

Use the `report` query to see which samples and ordinals contributed to the result. Unresolved declarations stay visible in coverage. Runtime helper use requires separate evidence. The version 11 review opens with `dumbest-security-desktop --git-credential-workload-review`. [PostgreSQL review](postgres.md#review-workloads-for-bound-git-credential-reports)

### Link Apache AuthUserFile declarations to selected verifier files

Select one synthetic Apache configuration and up to 63 related files. The worker matches each `AuthUserFile` declaration to an explicitly selected file with a complete `htpasswd` observation. The report keeps declaration order and section kinds such as Directory, Location and Conditional. Multiple declarations may point to the same file.

```sh
set -o pipefail
dumbest-security synthetic-apache-auth-lineage 2026-03-01T00:00:00Z \
  --base "$PWD/fixtures" fixtures/apache-auth-v1 -- fixtures/htpasswd-verifiers-v1 |
  dumbest-security from-format-lineage apache-auth-coverage
```

An absolute literal path can match directly. A relative path uses the explicitly supplied `--base` as its ServerRoot when the configuration fragment has no ServerRoot directive. Variables, escapes, parent traversal and a selected file without a recognized verifier format leave the declaration unresolved. Valid literal paths outside the selection are reported as unselected. The report covers the supplied configuration fragment. Include expansion, conditional execution, inherited authentication settings and runtime use require separate evidence.

The version 29 projection stores numeric sample positions and fixed labels. Query `from-format-lineage impact sample.01` to see the static declaration, or open the projection with `dumbest-security-desktop --format-lineage`.

Use the version-checked workflow for a scan saved with `--record-move-evidence`. Supply the configuration occurrence first, followed by the verifier occurrences in that scan.

```sh
dumbest-security observe-occurrence-apache-auth-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT \
  --base BASE -- CONFIG_OCC CONFIG VERIFIER_OCC VERIFIER |
  tee PRIVATE_REPORT_JSON |
  dumbest-security from-format-lineage snapshot |
  dumbest-security put-format DB KEYS domain.synthetic REPORT
cat PRIVATE_REPORT_JSON |
  dumbest-security put-format-lineage DB KEYS domain.synthetic REPORT
```

Version 30 retains the original scan ordinals and can be reopened with `get-format-lineage`. The [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan) checks the source binding to the stored scan.

### Review declared consumers of recorded Apache authentication files

Save a recorded Apache lineage report and attach [workload declarations](#store-portable-workload-references) to its source scan. The review joins declarations for the configuration and linked verifier files by their original occurrence ordinals. A verifier file appears once with each `AuthUserFile` declaration position and scope that refers to it.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-apache-auth-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-apache-auth-workload-review report
```

Supply `effective_at`, `known_at` and `references_through` in the request to replay an earlier view. Both dates default to the report's observation time, and an omitted cutoff selects the current attachment journal head. A cutoff of zero shows the original view before any attachments. An effective date before the report observation suppresses the Apache file links in the graph and still evaluates independent workload declarations at that earlier date. The knowledge time must admit the report observation.

The version 8 review opens with `dumbest-security-desktop --apache-auth-workload-review`. Use `from-apache-auth-workload-review impact sample.01` to trace the verifier's file references and declared consumers. The review covers file-level declarations. Apache configuration activation and runtime authentication need their own evidence. [PostgreSQL review](postgres.md#review-workloads-for-bound-apache-authentication-reports)

### Review declared consumers of a Google external account

Save a [recorded Google external account report](file-profiles.md#follow-a-google-external-accounts-declared-token-file) with `put-format` and `put-format-lineage`. Attach a [workload declaration batch](#store-portable-workload-references) to the same scan. The review joins declarations for the configuration and the selected subject token file by their recorded occurrence ordinals. A file selected only as a candidate has no review row. An unresolved reference leaves the configuration row and the recorded resolution status visible.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-google-external-account-workloads \
    DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-google-external-account-workload-review impact sample.01
```

The example selects a token file in sample 1. Its impact includes workloads declared for that file and workloads reached through the configuration's token-file reference. For reports with additional selections, obtain the matched sample from the review's `report` query. Set `effective_at` to evaluate the declaration intervals and `known_at` to bound the evidence considered. Both default to the report's observation date. The route through the configuration applies from that date. Earlier effective dates still show independently declared token consumers. Use `references_through` to replay the same receipt prefix, with zero selecting an empty prefix. These are possible impacts supported by declarations. Runtime authentication requires separate evidence.

The portable review opens after the original inputs move. Pass it to `dumbest-security-desktop --google-external-account-workload-review` for links to the files and declared workloads. [PostgreSQL review](postgres.md#review-workloads-for-bound-google-external-account-reports)

To compare two captures, export both reviews with their receipt cutoffs. Write the earlier review, the later review and the alignment as three JSON records on the anonymous input pipe. Supply one-to-one pairs for workloads known in both selected reviews.

```sh
set -o pipefail
{
  cat "$earlier_review" "$later_review"
  printf '%s\n' '{"workloads":[{"earlier":7,"later":9}]}'
} | dumbest-security compare-google-external-account-workload-reviews
```

The comparison reports each capture's token format and resolution, the original ordinals and changes in the active declarations for each role. Equal numeric workload IDs stay unpaired unless the alignment links them explicitly. A missing selection remains visible as a coverage limit. Use `--snapshot` on the comparison command to export the portable result, then use `from-google-external-account-workload-comparison report` to re-open it. The graph queries prefix node IDs with `earlier.` and `later.`.

The desktop opens the same snapshot with `--google-external-account-workload-comparison`. Each capture column shows the declared token format and resolution. Selecting a file or workload opens that capture's graph.

To compare two reports in one catalog, put their report IDs, review options and alignment into one request. The catalog reads the two reports and their declaration receipts in one transaction. Each side accepts the same date and receipt options as a single review.

```sh
cat <<'JSON' |
  dumbest-security compare-google-external-account-workloads DB KEYS domain.synthetic --snapshot
{
  "schema_version": 1,
  "earlier_report": "before",
  "later_report": "after",
  "earlier": {"schema_version": 1, "references_through": 1},
  "later": {"schema_version": 1, "references_through": 2},
  "alignment": {"workloads": [{"earlier": 7, "later": 9}]}
}
JSON
```

Omit `--snapshot` for the report. The snapshot can be reopened offline by the CLI and desktop. [PostgreSQL comparison](postgres.md#review-workloads-for-bound-google-external-account-reports)

### Trace libpq service password and TLS files

Select one synthetic libpq service configuration and the files declared by its profiles. The worker preserves the roles of the password file, trusted root certificate, client certificate and key, and CRL. Supply the client's absolute working directory with `--base` when resolving relative file declarations. The worker matches only the supplied files. It reports LDAP as deferred, and treats system trust and engine-based key references as unresolved file selections.

```sh
set -o pipefail
dumbest-security synthetic-postgres-service-lineage 2026-03-01T00:00:00Z \
  --base "$CLIENT_CWD" "$SERVICE_CONFIG" -- "$PASSWORD_FILE" "$ROOT_CERT" "$CLIENT_CERT" "$CLIENT_KEY" |
  dumbest-security from-format-lineage postgres-service-coverage
```

For a selected, recognized password file, the worker can evaluate an explicit individual host, port, database and user. It records the first matching row under the bounded password-file syntax, including wildcards and escaped delimiters. Numbering starts at one and counts parsed records, leaving comments and blank lines outside the count. The report carries the row position and empty or literal status. Inline passwords, LDAP, incomplete selectors and ambiguous connection settings leave row selection unchecked. Runtime configuration precedence, owner permissions and successful authentication require independent evidence.

Use `observe-occurrence-postgres-service-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT` to bind the report to a saved version-tracked scan. Pass `--base ABS_CWD` when needed, then `--` and the configuration occurrence and path followed by the other occurrence and path pairs. The version 34 report preserves the scan positions. Archive it with `put-format` and `put-format-lineage` and reopen with `get-format-lineage`, or bind it through the [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan).

Use `from-format-lineage impact pgpass.01.record.02` to trace the second record in sample 1 to its declared service, or open the projection with `dumbest-security-desktop --format-lineage`. Files and service profiles use report-local positions, with original scan ordinals shown for recorded sources.

### Link Apache TLS directives to selected files

Select one synthetic Apache configuration fragment and the files it names. The isolated worker shows each declaration's static scope, role and resolution status. It recognizes the server certificate, private key, certificate chain, client CA and revocation list, plus the proxy client certificate and key file, its chain, the upstream trust file and the proxy revocation list. Repeated declarations retain their positions. Each matched file contributes one dependency to the configuration workload.

Rule 69 adds the proxy client certificate and key file, its chain file, the proxy trust file and the proxy revocation-list file. The report keeps the proxy roles separate from the server certificate and private key roles, even when both refer to the same selected occurrence.

```sh
set -o pipefail
dumbest-security synthetic-apache-tls-lineage 2026-03-01T00:00:00Z \
  --base "$SERVER_ROOT" "$SERVER_ROOT/tls.conf" -- \
  "$SERVER_ROOT/server.crt" "$SERVER_ROOT/server.key" |
  dumbest-security from-format-lineage apache-tls-coverage
```

The dedicated worker reads one complete configuration up to 64 KiB and 2,048 lines. Each explicitly selected regular file referenced by the configuration has an 8 KiB limit. General format detection uses its usual 8 KiB sample limit. Use an absolute `--base` for relative paths when the selected fragment contains no `ServerRoot` declaration. Empty values, unmatched literals and deferred arguments have distinct statuses. The worker records the presence of includes and leaves them outside the selected fragment. Variables, provider identifiers, section conditions and effective runtime settings require separate evidence.

With a version-tracked SQLCipher scan, use `observe-occurrence-apache-tls-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT`. Supply the configuration occurrence and path first, followed by each selected TLS occurrence and path. The recorded report preserves original scan ordinals. Store it with the existing format and lineage archive commands or [bind it to a PostgreSQL scan](postgres.md#bind-recorded-format-lineage-to-a-scan).

Use `from-format-lineage impact sample.01` to trace the first selected TLS file to the configuration workload. The native desktop shows the same role and scope data with the sample and original occurrence positions. The graph records a declared dependency. The [PKI workflows](pki.md) handle certificate and trust verification.

Use the [Apache server certificate review](pki.md#trace-a-verified-apache-server-certificate) to connect a specific declaration to the verified X.509 leaf of its selected file.

### Link NetworkManager declarations to selected files

Select one synthetic NetworkManager profile followed by candidate material files. The sealed worker reads the selected files within the 8 KiB whole-file bound and checks static references against that selection. Absolute paths and literal local `file:///` URLs can match selected files. Relative paths, traversal and unsupported URLs stay deferred. The report identifies 802.1X and OpenVPN file roles, PKCS#11 provider declarations and supported embedded material by kind. The system CA flag records a profile setting. The report describes declared configuration.

```sh
dumbest-security synthetic-networkmanager-lineage RFC3339 PROFILE -- CA_FILE KEY_FILE |
  dumbest-security from-format-lineage networkmanager-coverage
```

Use `observe-occurrence-networkmanager-lineage DB KEYS domain.synthetic SCAN RFC3339 -- PROFILE_OCC PROFILE [OCC PATH ...]` with the original tracked capture. Version 54 records the approved capture and the selected occurrence positions. Extract the base report using `from-format-lineage snapshot` and save it with `put-format`. Store the full report under the same ID with `put-format-lineage`.

Replay using `from-format-lineage impact sample.01` or open the portable report with `dumbest-security-desktop --format-lineage`. The graph uses workload 1 for the connection profile and one static reference per matched file. The coverage view preserves distinct declaration roles that target the same file.

#### Review declared NetworkManager consumers

Attach [workload declarations](#browse-the-workload-attachment-journal) to the same scan that produced the saved version 54 report. Declare which workloads depend on the profile or its selected files, using their original scan occurrence positions.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-networkmanager-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-networkmanager-workload-review impact sample.01
```

Impact from `sample.01` reaches direct consumers of the first selected file and consumers of the profile from the date its file declarations were observed. The review groups file roles under the original occurrence and preserves the states of deferred, embedded, provider and unselected declarations. Active use of a connection requires separate runtime evidence.

Set `effective_at` to evaluate dependencies at a chosen date, `known_at` to bound the evidence considered and `references_through` to pin the declaration receipt. The dates default to the report's observation date. Receipt cutoff zero replays the profile before workload attachments. Inspect the portable version 19 review with the `report` query or `dumbest-security-desktop --networkmanager-workload-review`. [PostgreSQL replay](postgres.md#review-workloads-for-bound-networkmanager-reports)

#### Compare NetworkManager declarations across captures

Supply two reports for the connection profile in observation order. The comparison aligns declaration roles by their recorded settings. Use a one-to-one target alignment when you have reviewed which selected files correspond across the captures. Positions start at 1 for selected files. Position zero holds the profile.

```sh
set -o pipefail
{
  dumbest-security get-format-lineage DB KEYS domain.synthetic earlier
  dumbest-security get-format-lineage DB KEYS domain.synthetic later
  printf '%s\n' '{"targets":[{"earlier":1,"later":2}]}'
} | dumbest-security compare-networkmanager-lineages changes
```

The report lists each material role, its state in each capture and the original scan ordinal when available. It distinguishes an aligned target, a different target under the supplied alignment and two targets with no pairing. With an empty target list, selected files remain unpaired even when their sample positions agree. Provider and embedded declarations are compared by their recorded kinds. File identity and equality of credential values require separate evidence.

Use the `snapshot` query to export the portable comparison. Replay it with `from-networkmanager-lineage-comparison changes` or `dumbest-security-desktop --networkmanager-lineage-comparison`. The `earlier` and `later` queries return one validated endpoint. **Target observations** shows the recorded format evidence for the aligned samples. Recorded comparison snapshots require both scan sequence and completion time to increase. Two standalone synthetic reports can also be compared.

#### Archive a NetworkManager comparison

Catalog format 50 stores the two reports and their normalized alignment under an immutable run ID. Use a [verified encrypted copy](#encrypted-local-history) to add the collection to an older catalog while preserving the original.

```sh
set -o pipefail
cat ./networkmanager-comparison.json |
  dumbest-security put-networkmanager-lineage-comparison DB KEYS domain.synthetic RUN
dumbest-security list-networkmanager-lineage-comparisons DB KEYS domain.synthetic
dumbest-security get-networkmanager-lineage-comparison DB KEYS domain.synthetic RUN |
  dumbest-security from-networkmanager-lineage-comparison changes
```

An identical retry succeeds. A write with different reports or alignment under the same ID is refused. The catalog checks the typed comparison on replay, verification and encrypted copy. Listing returns up to 16 runs with their observation dates, reference counts and alignment count. Use `next_after` as the final argument for another page. The archive is self-contained and retains the producer's original capture positions. [PostgreSQL archive](postgres.md#store-networkmanager-reference-comparisons)

### Link OpenVPN declarations to selected files

Select one synthetic OpenVPN configuration followed by its candidate material files. The configuration can be up to 64 KiB with 2,048 lines, 32 connection profiles and up to 128 declarations. Each candidate uses the 8 KiB whole-file bound. The worker recognizes CA and certificate files, private keys, PKCS#12 bundles, revocation lists, DH parameters, TLS protection keys, static shared keys, token-generation keys, and supported password and passphrase declarations.

```sh
set -o pipefail
dumbest-security synthetic-openvpn-lineage RFC3339 --base /ABS/SOURCE CONFIG -- CA_FILE KEY_FILE |
  dumbest-security from-format-lineage openvpn-coverage
```

Absolute literals can match selected files directly. Relative literals require an explicitly supplied base. A `config` include or `cd` directive leaves relative locations unresolved. The report distinguishes selected files, files outside the selection, unresolved declarations, embedded material, prompts and disabled DH parameters. It records the profile that declared each setting. Inherited defaults and active connections require separate evidence.

Use `observe-occurrence-openvpn-lineage DB KEYS domain.synthetic SCAN RFC3339 [--base ABS_DIR] -- CONFIG_OCC CONFIG [OCC PATH ...]` with the original tracked capture. Version 52 records the approved capture and the selected occurrence positions. Extract the base report using `from-format-lineage snapshot` and save it with `put-format`. Store the full report under the same ID with `put-format-lineage`. The [bound PostgreSQL archive](postgres.md#bind-recorded-format-lineage-to-a-scan) accepts the same projection.

Replay using `from-format-lineage impact sample.01` or open the report with `dumbest-security-desktop --format-lineage` and select a file from the OpenVPN declarations. In this graph, workload 1 is the configuration scope and workload 2 is connection profile 1.

#### Review declared OpenVPN consumers

Attach a [workload declaration batch](#store-portable-workload-references) to the capture behind the saved report. The review joins declarations for the configuration and its selected files at their recorded scan positions. Each selected file shows the role, configuration declaration position and connection profile where it was referenced.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-openvpn-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-openvpn-workload-review impact sample.02
```

In this example, `sample.02` is the second selected material file. Impact reaches workloads explicitly declared against that file and, from the OpenVPN observation date, workloads that depend on the configuration. The report distinguishes workload IDs from the static configuration and connection scopes. Deferred, embedded and unselected declarations remain visible in coverage.

Set `effective_at` to evaluate the dependencies at a chosen date, and `known_at` to bound the evidence considered. Both default to the report's observation date. Set `references_through` to the stored receipt sequence for repeatable results or to zero to replay before workload attachments. Use the `report` query or `dumbest-security-desktop --openvpn-workload-review` to inspect the portable version 17 review. Active OpenVPN connections require separate evidence. [PostgreSQL review](postgres.md#review-workloads-for-bound-openvpn-reports)

### Link NGINX TLS directives to selected files

Select one synthetic NGINX fragment and the files it declares. The worker emits the enclosing block type and position, file role and resolution status for server certificates, private keys, client CA files, trust files, revocation lists and private key passphrase files. It retains declaration order and records one dependency per block and selected file. A file shared by two server blocks has two declaring consumers in the impact view.

Detector rule 68 also recognises fragments with `proxy_ssl_certificate`, `proxy_ssl_certificate_key`, `proxy_ssl_trusted_certificate`, `proxy_ssl_crl` or `proxy_ssl_password_file`. The report records separate proxy roles for the client certificate, its key, the trust and revocation files, and the passphrase file. The proxy roles use the same explicit file selection and retain their declaring block, including location blocks.

Detector rule 75 adds the `session_ticket_key` role for `ssl_session_ticket_key`. The worker retains each declaration in order and links an explicitly selected file to every block that declares it. Literal paths absent from the selection and dynamic arguments keep their respective unresolved statuses. Key bytes and paths stay inside the worker. As with other TLS roles, the selected fragment reports declarations and leaves runtime inheritance outside the captured evidence.

```sh
set -o pipefail
dumbest-security synthetic-nginx-tls-lineage 2026-03-01T00:00:00Z \
  --base "$NGINX_PREFIX" "$NGINX_PREFIX/tls.conf" -- \
  "$NGINX_PREFIX/server.crt" "$NGINX_PREFIX/server.key" "$NGINX_PREFIX/key-passphrases" |
  dumbest-security from-format-lineage nginx-tls-coverage
```

The dedicated worker reads one complete configuration up to 64 KiB and explicitly selected regular files up to 8 KiB each. Its grammar permits quoted arguments and nested blocks, within a limit of 2,048 statements and 256 supported blocks. The general format detector uses its 8 KiB sample limit. Relative literals require an absolute `--base`. Dynamic arguments, alternate key providers, patterns and paths outside the supported lexical subset remain deferred. A literal file outside the selection is recorded as unselected. Include directives contribute a coverage flag and remain outside the selected fragment. The fragment provides evidence about declarations. Runtime inheritance and certificate trust require their own evidence.

`observe-occurrence-nginx-tls-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT` accepts the same optional `--base` followed by `--`, the configuration occurrence and path, and the selected occurrence and path pairs. The recorded report carries each original scan ordinal. Use the existing `put-format` and `put-format-lineage` collection to archive it, or use the [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan) after placing the matching scan in the broker's catalog.

Use `--with-headers` before `--base` or `--` to include selected targets up to 1 MiB. The configuration is read in full within its existing bound. Targets larger than 8 KiB contribute a bounded prefix sample and their original scan positions. A report that includes a prefix uses recorded lineage version 56. This lets a large file participate in a [trust-bundle review](pki.md#trace-certificates-in-nginx-trust-bundles) alongside a separately observed certificate page.

Join the saved block declarations to a verified server or proxy client certificate and the active workload declarations with the [NGINX certificate review](pki.md#trace-verified-certificates-through-recorded-nginx-blocks).

Open the portable report with `dumbest-security-desktop --format-lineage` and select a matched file to inspect its declared impact. The CLI provides the same query through `from-format-lineage impact sample.01` for the first selected file.

Supported blocks are numbered in opening order. Top-level declarations use block 0. Graph workload IDs use the block position plus one, so `workload.3` addresses block 2 of that report. These IDs are local to the report. Reports in schema 43 and recorded schema 44 retain the block positions. Earlier reports in schemas 41 and 42 replay their configuration-wide workload.

### Review declared consumers of NGINX proxy TLS files

Attach workload declarations to the original scan with `put-lineage`. The review reads the recorded configuration and files selected by proxy TLS declarations. It also shows unresolved settings with their roles and block positions.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-nginx-proxy-tls-workloads "$catalog_dir" "$key_dir" domain.synthetic proxy-report --snapshot |
  dumbest-security from-nginx-proxy-tls-workload-review report
~~~

Use `effective_at` to evaluate declaration intervals and `known_at` to select the declarations observed by that instant. Both default to the configuration observation time. An effective date before that observation withholds the configuration dependency edges. `references_through` pins the lookup to a workload receipt cutoff. Use zero to replay a view before any receipts.

Use `from-nginx-proxy-tls-workload-review impact sample.01` to trace a selected proxy file through its declaring block and configuration to declared consumers. The same snapshot opens in `dumbest-security-desktop --nginx-proxy-tls-workload-review`. Runtime consumption requires separate evidence. [PostgreSQL replay](postgres.md#review-workloads-for-bound-nginx-proxy-tls-reports)

### Link PostgreSQL TLS settings to selected files

Select one synthetic PostgreSQL configuration and the files it declares. The sealed worker retains the last assignment in the supplied fragment for each of `ssl_cert_file`, `ssl_key_file`, `ssl_ca_file` and `ssl_crl_file`. The report also shows the fragment's `ssl` setting and whether it contains include directives. Use `--base` to supply the absolute data directory for relative paths. Absolute paths can be matched without a base.

```sh
set -o pipefail
dumbest-security synthetic-postgres-tls-lineage 2026-03-01T00:00:00Z \
  --base "$DATA_DIR" "$DATA_DIR/postgresql.conf" -- \
  "$DATA_DIR/server.crt" "$DATA_DIR/server.key" "$DATA_DIR/client-ca.crt" |
  dumbest-security from-format-lineage postgres-tls-coverage
```

The worker reads only explicitly selected regular files. It accepts a configuration up to 64 KiB and targets up to 8 KiB each. Empty values, unmatched literals and deferred paths have distinct statuses. A file shared by multiple roles produces one graph edge and retains every role in the report. The graph records a declared file reference. Configure certificate trust or key validation through the dedicated [PKI workflows](pki.md). Includes, default filenames, command-line overrides, directory-based revocation lists and effective runtime settings fall outside this projection.

For version-checked evidence, record the scan with `scan --record-move-evidence --save`. Supply the configuration occurrence and path first, followed by each selected TLS file and its original occurrence in the same scan.

```sh
set -o pipefail
dumbest-security observe-occurrence-postgres-tls-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT \
  --base "$DATA_DIR" -- CONFIG_OCC "$DATA_DIR/postgresql.conf" \
  CERT_OCC "$DATA_DIR/server.crt" KEY_OCC "$DATA_DIR/server.key" |
  tee PRIVATE_REPORT_JSON |
  dumbest-security from-format-lineage snapshot |
  dumbest-security put-format DB KEYS domain.synthetic REPORT
cat PRIVATE_REPORT_JSON |
  dumbest-security put-format-lineage DB KEYS domain.synthetic REPORT
```

The version 32 report preserves the scan positions. Reopen it with `get-format-lineage` and use `from-format-lineage impact sample.01` to follow the selected certificate file to the configuration workload. The portable report also opens in `dumbest-security-desktop --format-lineage`. [Bind the report to a PostgreSQL scan](postgres.md#bind-recorded-format-lineage-to-a-scan).

Use the [verified server certificate review](pki.md#trace-the-verified-server-certificate-of-a-postgresql-configuration) to extend this file-level path to the specific verified certificate version from the same capture.

### Link Cargo manifest registries to selected credential files

Select one synthetic Cargo manifest and up to 63 credential files. Each selected file is read in its entirety within the 8 KiB limit. The worker matches explicit dependency `registry` values to token entries under `registries.NAME` in the selected credential files. It checks dependency, development, build, target and workspace dependency tables. Target conditions remain static declarations. A mixed source declaration that supplies a path or Git source alongside a registry causes refusal.

```sh
set -o pipefail
dumbest-security synthetic-cargo-registry-lineage 2026-03-01T00:00:00Z \
  fixtures/cargo-registry-manifest-v1 -- fixtures/cargo-registry-credentials-v1 |
  dumbest-security from-format-lineage cargo-registry-coverage
```

Each distinct registry name contributes once. The sample identifies one credential file with one empty token and one literal token. One registry has no matching selected token entry. If the same name has a token entry in multiple selected files, it contributes to `ambiguous` and creates no graph edge. The output contains numeric sample positions and token shape counts. `matched_references` counts linked files. The default `registry.token` entry contributes to credential format evidence. Registry matching uses the explicit named entries.

Use `from-format-lineage impact sample.01` to follow a linked file to the manifest's declared workload. Pipe the report to `dumbest-security-desktop --format-lineage` to inspect the same evidence. The relationships describe static registry declarations. Configuration precedence, resolved endpoints, actual authentication and effective target selection require separate evidence.

To bind the files to an existing scan saved with `--record-move-evidence`, supply the manifest occurrence first and each credential file with its occurrence from that scan. Use a private path for the report file.

```sh
dumbest-security observe-occurrence-cargo-registry-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT \
  -- MANIFEST_OCC MANIFEST CREDENTIAL_OCC CREDENTIAL_FILE |
  tee PRIVATE_REPORT_JSON |
  dumbest-security from-format-lineage snapshot |
  dumbest-security put-format DB KEYS domain.synthetic REPORT
cat PRIVATE_REPORT_JSON |
  dumbest-security put-format-lineage DB KEYS domain.synthetic REPORT

dumbest-security get-format-lineage DB KEYS domain.synthetic REPORT |
  dumbest-security from-format-lineage cargo-registry-coverage
```

The recorded version 28 projection retains the source capture and original ordinals. The unbound version 27 projection uses report-local sample positions. [PostgreSQL source transfer](postgres.md#bind-recorded-format-lineage-to-a-scan)

### Review declared consumers of recorded Cargo registry files

Save a recorded Cargo lineage report and attach [workload declarations](#store-portable-workload-references) to the same scan. The review joins declarations for the manifest and the linked credential files by original occurrence ordinal. It includes a linked file once, including when several registry names match it.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-cargo-registry-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-cargo-registry-workload-review report
```

By default the review uses the report's observation time for both dates and the current workload attachment cutoff. Supply `effective_at` and `known_at` as RFC3339 dates and `references_through` as a sequence to replay an earlier view. The knowledge time must be at or after the report observation. The report counts active, ended, not-yet-effective and later-recorded declarations at the selected dates. A cutoff of zero shows the original empty declaration view.

Use `from-cargo-registry-workload-review impact sample.01` to trace a credential file's observed relationships and declared consumers. The version 7 review also opens with `dumbest-security-desktop --cargo-registry-workload-review`. The output describes file-level declarations. Runtime authentication and the registry used by an individual consumer require separate evidence. [PostgreSQL review](postgres.md#review-workloads-for-bound-cargo-registry-reports)

### Compare declared Cargo registry workloads across captures

Export one compact workload review from each capture and supply an explicit one-to-one workload alignment. Place the earlier capture first. The effective dates and the knowledge dates must each be chronological. Each paired workload must have a known declaration in the selected files for its capture. Equal workload numbers without an explicit pair appear as separate rows.

```sh
set -o pipefail
printf '%s\n' "$(cat earlier-review.json)" "$(cat later-review.json)" \
  '{"workloads":[{"earlier":7,"later":12}]}' |
  dumbest-security compare-cargo-registry-workload-reviews --snapshot |
  tee PRIVATE_COMPARISON_JSON |
  dumbest-security from-cargo-registry-workload-comparison report
```

The comparison preserves each capture's receipt cutoff, effective date, knowledge date and original occurrence ordinals. It compares manifest declarations by role. It lists credential-file declarations separately for each capture and summarizes whether either side has active declarations. The credential lists retain the state of each declaration. Registry evidence observed after an effective date is marked as such. A capture without any linked credential file leaves that side's support unknown. File continuity, token changes and runtime use require separate evidence.

Open the portable comparison through an anonymous pipe with `dumbest-security-desktop --cargo-registry-workload-comparison`. The offline CLI also accepts `from-cargo-registry-workload-comparison impact later.sample.01` to inspect the later capture's evidence. Each side uses its own graph namespace. The source reviews can come from SQLCipher or the [PostgreSQL broker](postgres.md#review-workloads-for-bound-cargo-registry-reports).

#### Archive a Cargo registry workload comparison

Use catalog format 42 or later. Supply the two stored report IDs in capture order on the first input line, followed by the portable comparison. Each report must reproduce the archived review at its exact effective date, knowledge date and attachment cutoff. A retry with the same IDs and evidence succeeds. Different evidence under the same archive ID is refused.

```sh
set -o pipefail
{
  printf '%s\n' '{"schema_version":1,"earlier":"cargo-old","later":"cargo-new"}'
  cat PRIVATE_COMPARISON_JSON
} | dumbest-security put-cargo-registry-workload-comparison DB KEYS domain.synthetic cargo-review

dumbest-security get-cargo-registry-workload-comparison DB KEYS domain.synthetic cargo-review |
  dumbest-security from-cargo-registry-workload-comparison report
dumbest-security list-cargo-registry-workload-comparisons DB KEYS domain.synthetic
```

Reopening checks both reports and their receipt cutoffs in the same read transaction. A later receipt leaves the archived view reproducible. The list shows both source report IDs and the stored dates and receipts, with up to 16 archives per page. Supply `next_after` as the optional final argument for the next page. [PostgreSQL archive](postgres.md#archive-a-cargo-registry-workload-comparison)

### Link Gradle declarations to selected files

The sealed worker matches `systemProp.javax.net.ssl.keyStore`, `systemProp.javax.net.ssl.trustStore`, their `-D` counterparts in `org.gradle.jvmargs`, and `signing.secretKeyRingFile` against an explicit file selection. The report preserves the property and JVM roles separately. Two roles that point to the same selected file contribute one graph edge, with both roles visible in the report.

```sh
set -o pipefail
dumbest-security synthetic-gradle-lineage 2026-03-01T00:00:00Z \
  --base "$PWD/fixtures" fixtures/gradle-file-references-v1 -- \
  fixtures/synthetic-jks-trust-v1.bin fixtures/openpgp-keybox-v1.kbx |
  dumbest-security from-format-lineage gradle-coverage
```

Use an explicit absolute `--base` to authorize interpretation of relative references. Substitutions, parent traversal, `NONE`, repeated JVM store options and explicit unsupported store types are deferred. Unsupported or incomplete JVM options leave JVM bindings unconfirmed for that property. The worker opens only the selected inputs. Report version 25 carries fixed file roles, binding states and sample positions. The graph records static declarations, and runtime store choice and usage require separate evidence.

For files in a saved scan with file-version observations, `observe-occurrence-gradle-lineage DB KEYS domain.synthetic SCAN OBSERVED_AT --base BASE -- CONFIG_OCC CONFIG [OCC PATH ...]` verifies the selected occurrences and produces version 26 with their original ordinals. Save the base snapshot with `put-format` and the full report with `put-format-lineage` under the same report ID. The saved report opens with `get-format-lineage` and feeds `from-format-lineage gradle-coverage` or `dumbest-security-desktop --format-lineage`. The [PostgreSQL transfer](postgres.md#bind-recorded-format-lineage-to-a-scan) preserves the original capture and positions.

### Review declared consumers of recorded Gradle files

Save a version 26 [Gradle file report](#link-gradle-declarations-to-selected-files) in the catalog and attach [workload declarations](#store-portable-workload-references) to its original scan. The review joins declarations for the configuration and the selected files by their original occurrence positions. It shows each file once with all its declared roles. Workloads must have been declared for the selected position in that scan.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-gradle-workloads DB KEYS domain.synthetic REPORT --snapshot |
  dumbest-security from-gradle-workload-review
```

Use `effective_at` and `known_at` to select the effective date and the observation dates visible in the report. Both default to the report's observation date. Pin `references_through` to the returned declaration cutoff to repeat a view after other scans receive declarations. The graph withholds static Gradle links before their observation date. An active declaration describes a recorded reference. Runtime use requires separate evidence.

Pipe the same export to `dumbest-security-desktop --gradle-workload-review` for the desktop view. The offline CLI also accepts graph queries such as `from-gradle-workload-review impact sample.01`. [PostgreSQL replay](postgres.md#review-workloads-for-bound-gradle-reports)

### Compare declared Gradle workloads across captures

Supply two portable Gradle workload reviews in capture order, followed by an explicit one-to-one workload alignment. The earlier capture must have completed first. Effective dates and knowledge dates must each be chronological. Each paired workload must be visible in the selected review for its capture. Equal numbers without a supplied pair stay unpaired.

```sh
set -o pipefail
printf '%s\n' "$(cat earlier-review.json)" "$(cat later-review.json)" \
  '{"workloads":[{"earlier":8,"later":12}]}' |
  dumbest-security compare-gradle-workload-reviews --snapshot |
  dumbest-security from-gradle-workload-comparison
```

Use one compact review per line as emitted by either catalog. The comparison retains both receipt cutoffs, dates and original occurrence positions. It shows the declaration state for the configuration and each file role. An unselected file, an unresolved value, an empty setting and an absent setting have separate states. A role with active declarations in both views can point to different captured files. Runtime use and file identity require separate evidence.

Pipe the comparison to `dumbest-security-desktop --gradle-workload-comparison` for the desktop view. Both viewers keep the captured graph namespaces independent. A query such as `from-gradle-workload-comparison impact later.sample.01` evaluates the recorded relationships on the later side.

#### Store Gradle workload comparisons

Use a format 41 catalog and a run ID for the archived comparison. Submit a portable comparison produced by `compare-gradle-workload-reviews --snapshot`. The catalog preserves both capture views and their aligned workloads. Submit identical evidence to repeat a successful write. Different evidence under the same ID is refused.

```sh
set -o pipefail
cat comparison.json |
  dumbest-security put-gradle-workload-comparison DB KEYS domain.synthetic gradle-review
dumbest-security get-gradle-workload-comparison DB KEYS domain.synthetic gradle-review |
  dumbest-security from-gradle-workload-comparison report
dumbest-security list-gradle-workload-comparisons DB KEYS domain.synthetic
```

The list returns up to 16 summaries in case-sensitive archive ID order. Each summary contains the two capture sequences, dates, receipt cutoffs, visible receipt IDs and the number of aligned workloads. Pass `next_after` as the final argument when another page is available. The list validates the complete page and the next archive before returning a continuation.

The archive is a portable record of the supplied evidence. Capture positions and receipt IDs belong to their original catalogs. The destination validates the typed snapshot and can replay it independently of the source catalogs. [PostgreSQL archive](postgres.md#archive-gradle-workload-comparisons)

To verify a comparison against the catalog that created its two reviews, supply the original format report IDs in capture order. The catalog rebuilds both reviews in one read transaction at the effective dates, knowledge dates and receipt cutoffs in the archive. Replay returns the portable comparison only when both full reviews match. An independently imported archive can still be opened with `get-gradle-workload-comparison`.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"early-gradle-report","later":"late-gradle-report"}' |
  dumbest-security replay-gradle-workload-comparison DB KEYS domain.synthetic gradle-review |
  dumbest-security from-gradle-workload-comparison report
```

### Link Java TLS options to selected store files

Select a synthetic [Java argument file](file-profiles.md#recognize-java-tls-argument-files) or [Java-style properties file](file-profiles.md#find-store-declarations-in-java-style-properties) and the store files to check. `--base` supplies the directory for resolving relative paths. The sealed worker matches literal paths only against this selection. Parent-directory paths, placeholders, the `NONE` store marker and explicitly selected types outside JKS, JCEKS and PKCS12 are deferred. The target's observed format and the property declaring its role are separate evidence.

This example uses a tracked scan whose first three files are the launcher options, key store and trust store, in that order. The launcher options must be the first selected input.

~~~text
-Djavax.net.ssl.keyStore=b.jks
-Djavax.net.ssl.trustStore=c.jks
~~~

~~~sh
set -o pipefail
dumbest-security observe-occurrence-java-tls-lineage "$catalog_dir" "$key_dir" domain.synthetic java-scan \
  2099-06-03T00:00:00Z --base "$fixture_dir" -- \
  occ.00000 "$fixture_dir/a.args" occ.00001 "$fixture_dir/b.jks" occ.00002 "$fixture_dir/c.jks" |
  dumbest-security from-format-lineage java-tls-coverage
~~~

For files selected outside a catalog, use `synthetic-java-tls-lineage RFC3339 [--base ABS_DIR] CONFIG -- [STORE...]`. Both commands accept up to 64 files of at most 8 KiB each. Each declared role is selected, outside the selection, deferred or empty. Two roles pointing to the same file share one possible dependency path and keep both role records. Establishing effective options and TLS use for a live JVM requires separate evidence.

The recorded version 18 report retains the original scan ordinals. Save its base snapshot through `from-format-lineage snapshot` and `put-format`, then attach it with `put-format-lineage` under the same report ID. The [isolated PostgreSQL broker](postgres.md#bind-recorded-format-lineage-to-a-scan) can bind and reopen the same report. Query `impact-evidence jks-keystore --as-of EFFECTIVE_AT` for the JKS observations and their active references. The native `--format-lineage` view opens at **Evidence impact** for the Java report, with both roles visible.

### Review declared consumers of recorded pip TLS files

Attach workload declarations to the original tracked scan with `put-lineage`. The review uses the archived report to select the configuration and the original occurrences with a matched `cert` or `client-cert` setting. A file can retain multiple section and role pairs. The coverage count describes the visible receipt as a whole. The report lists declarations for the selected occurrences.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-pip-tls-workloads "$catalog_dir" "$key_dir" domain.synthetic pip-report --snapshot |
  dumbest-security from-pip-tls-workload-review report
~~~

The observation time is the default effective and knowledge date. Set `effective_at` to evaluate declared intervals at a specific time after the scan, and `known_at` to include declarations observed through that date. The knowledge date must be at or after the report observation. `references_through` pins the receipt lookup. Zero selects an empty declaration history. At an effective date before the report observation, applicable workload declarations remain visible and the static pip TLS edges are withheld.

Use the snapshot with `from-pip-tls-workload-review impact sample.01` or `dumbest-security-desktop --pip-tls-workload-review`. The review shows the original occurrence, section and TLS role, along with the active declared workloads. Actual pip execution and TLS use require separate evidence. [PostgreSQL replay](postgres.md#review-workloads-for-bound-pip-tls-reports)

### Compare declared pip TLS workloads across captures

Compare two archived pip TLS workload reviews in capture order. The capture completion times must be distinct. The effective dates and knowledge dates must each be chronological. Supply an explicit one-to-one workload alignment using IDs visible at the corresponding knowledge dates. Equal numeric IDs without a pair stay unpaired. The receipt cutoffs remain local to each review.

~~~sh
set -o pipefail
{
  printf '%s\n' '{"schema_version":1}' |
    dumbest-security review-pip-tls-workloads "$catalog_dir" "$key_dir" domain.synthetic earlier-pip --snapshot
  printf '%s\n' '{"schema_version":1}' |
    dumbest-security review-pip-tls-workloads "$catalog_dir" "$key_dir" domain.synthetic later-pip --snapshot
  printf '%s\n' '{"workloads":[{"earlier":10,"later":30}]}'
} | dumbest-security compare-pip-tls-workload-reviews
~~~

The comparison matches the configuration role and each TLS setting by pip section and option. It lists the recorded occurrence and declaration state for each side that supplied evidence. A deferred, empty, absent or unselected setting leaves that role without a selected file on its side. A review effective before its TLS settings were observed qualifies those role changes separately. File continuity and actual TLS use require separate evidence.

Add `--snapshot` to the comparison command to forward the bounded pair through an anonymous pipe. `from-pip-tls-workload-comparison impact earlier.sample.01` and `from-pip-tls-workload-comparison lineage later.workload.consumer.30` query the isolated evidence for each capture. Open the same snapshot with `dumbest-security-desktop --pip-tls-workload-comparison` to navigate from the side-by-side comparison to the individual file or workload. [PostgreSQL review source](postgres.md#review-workloads-for-bound-pip-tls-reports)

### Store pip TLS workload comparisons

Archive the portable output from `compare-pip-tls-workload-reviews --snapshot` in a format 34 catalog. Each record keeps both original capture positions and completion times, the effective and knowledge dates, the declaration receipts and their cutoffs, and the explicit workload alignment. Replay uses that recorded evidence. An identical retry under the same run ID succeeds. A write with different evidence for the same run ID is refused.

~~~sh
set -o pipefail
cat SYNTHETIC-COMPARISON.json |
  dumbest-security put-pip-tls-workload-comparison "$catalog_dir" "$key_dir" domain.synthetic 901
dumbest-security list-pip-tls-workload-comparisons "$catalog_dir" "$key_dir" domain.synthetic
dumbest-security get-pip-tls-workload-comparison "$catalog_dir" "$key_dir" domain.synthetic 901 |
  dumbest-security from-pip-tls-workload-comparison report
~~~

The list returns up to 16 summaries. Pass the returned `next_after` as the final argument to read the next page. The export can also feed `dumbest-security-desktop --pip-tls-workload-comparison`. Use `copy` to upgrade a format 33 catalog to a verified format 34 destination in a separate directory with its own key. [PostgreSQL archive](postgres.md#store-pip-tls-workload-comparisons)

## Store Java TLS workload comparisons

Archive the portable output from `compare-java-tls-workload-reviews --snapshot` in a format 35 catalog. Each record keeps the original certificate comparison, the two capture reviews, the declaration receipts and their cutoffs, and the reviewed pairs of store files and workloads. An identical retry under the same run ID succeeds. A write with different evidence for the same ID is refused.

```sh
set -o pipefail
cat sealed-comparison.json |
  dumbest-security put-java-tls-workload-comparison DB KEYS domain.synthetic RUN
dumbest-security list-java-tls-workload-comparisons DB KEYS domain.synthetic
dumbest-security get-java-tls-workload-comparison DB KEYS domain.synthetic RUN |
  dumbest-security from-java-tls-workload-comparison
```

The list returns up to 16 summaries with the capture sequences, dates, receipt cutoffs and alignment counts. Pass the returned `next_after` as the final argument to read the next page. The export can also feed `dumbest-security-desktop --java-tls-workload-comparison`. Use `copy` to migrate a format 34 catalog into a separate verified destination with its own key. [PostgreSQL archive](postgres.md#store-java-tls-workload-comparisons)

To verify a saved comparison against its sources, supply the saved X.509 comparison run and the two ordered Java TLS inventory runs from `put-x509`.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"pair","earlier":"before","later":"after"}' |
  dumbest-security replay-java-tls-workload-comparison DB KEYS domain.synthetic RUN |
  dumbest-security from-java-tls-workload-comparison
```

In one read transaction the catalog recovers both inventories from their recorded scans and rebuilds the reviews at the archived effective, knowledge and reference cutoffs. The command returns the saved snapshot only when the reviews and the independent X.509 comparison match it exactly. Subsequent reference attachments leave the pinned results stable. The saved alignment represents the original reviewer's selections.

### Link npm client certificate and key declarations

Select one synthetic npm configuration and up to 63 candidate files of at most 8 KiB each. The worker reads the pinned inputs and compares literal `certfile` and `keyfile` paths with the normalized paths of the selected files. Set `--base ABS_DIR` to supply the working-directory context for relative declarations. The worker defers relative references without that context, along with variables, reserved scalars, home-directory shortcuts, traversal and wildcard forms.

~~~sh
set -o pipefail
dumbest-security synthetic-npm-lineage 2099-06-03T00:00:00Z --base "$fixture_dir" \
  "$fixture_dir/npm-config" -- "$fixture_dir/client-cert.pem" "$fixture_dir/client-key.pem" |
  dumbest-security from-format-lineage npm-coverage
~~~

The version 9 report assigns one opaque workload position to each registry scope with a client file declaration. Each role records a selected sample position, an unmatched literal, an empty setting or a deferred path. When both roles refer to one selected file, the graph keeps one declared edge carrying both roles. Sample observations describe the selected bytes independently of the role declared for them. The registry scope, file paths and source bytes stay in the sealed worker.

Use the [format lineage archive](#trace-declared-workloads-from-a-format-observation) with the exact base format snapshot from `from-format-lineage snapshot`. Both catalogs accept the same report. In the native `--format-lineage` view, open **Evidence impact** and expand **Registry settings** to follow a selected file into its lineage. [PostgreSQL format lineage](postgres.md#synthetic-workload-references-to-format-samples)

### Link npm declarations to recorded file versions

Save a synthetic scan with `scan --record-move-evidence --save`. Use the occurrence IDs from that scan and supply the npm configuration first. The example assumes that the scan assigned ordinals 0, 1 and 2 to the certificate, key and configuration respectively.

~~~sh
set -o pipefail
dumbest-security observe-occurrence-npm-lineage "$catalog_dir" "$key_dir" domain.synthetic npm-scan \
  2099-06-03T00:00:00Z --base "$fixture_dir" -- \
  occ.00002 "$fixture_dir/npm-config" \
  occ.00000 "$fixture_dir/client-cert.pem" \
  occ.00001 "$fixture_dir/client-key.pem" |
  dumbest-security from-format-lineage npm-coverage
~~~

The local catalog checks every selected path and file version against its tracked occurrence before the worker reads any bytes. The worker checks the versions again after reading. A missing tracking record, a changed version, a repeated occurrence or an observation earlier than the scan causes refusal.

The version 10 report carries the same role and link evidence as version 9, with the original capture and an ordinal for each sample in selection order. The CLI coverage report exposes that mapping. The desktop displays the source capture and the recorded occurrences beside the sample links. Both archives preserve the original capture numbers when reopening the report. Those numbers belong to the producing catalog.

To bind the archived report to a PostgreSQL scan, save the base format and the version 10 attachment under the same report ID. `export-format-lineage-source DB KEYS domain.synthetic REPORT POSTGRES_SCAN` resolves the producer's capture and checks its tracked occurrences in the same read transaction. The export contains the archived report, the redacted scan and the intended PostgreSQL scan ID. It reads the stored observations, so it remains usable after the synthetic source files change. [Import and replay in PostgreSQL](postgres.md#bind-recorded-format-lineage-to-a-scan)

### Review declared consumers of recorded npm files

Attach a synthetic declaration batch to the original scan with [`put-lineage`](#store-portable-workload-references). The review joins declarations for the npm configuration and matched client files by their original occurrence ordinals. It lists the relevant registry positions and roles alongside the declared workloads for each file.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-npm-workloads "$catalog_dir" "$key_dir" domain.synthetic npm-report --snapshot |
  dumbest-security from-npm-workload-review report
~~~

The request accepts `effective_at`, `known_at` and `references_through`. Both dates default to the report's observation time. The effective date checks each declaration's validity interval. The knowledge date excludes assertions observed later. Use the same receipt cutoff to reproduce the visible declaration batch, or use zero to view an empty prefix. Static npm links become effective at the format observation. The workload relationships describe declared references and potential impact.

Pipe the same review snapshot into `from-npm-workload-review lineage sample.01` or `dumbest-security-desktop --npm-workload-review`. The graph uses `workload.consumer.N` for the declared workloads and preserves the original identifiers for registry scopes. Select a file or workload in the read-only window to inspect its lineage. [PostgreSQL review](postgres.md#review-workloads-for-bound-npm-reports)

### Trace declared workloads from a format observation

Use `impact-evidence LABEL --as-of RFC3339` on a saved format lineage report. It groups the active references to matching samples by workload and preserves the sample IDs, matching observation IDs and reference confidence. A matching sample with zero active references still appears in the result. Credential rules also return the capture's counts for observed, no-match and unassessed samples.

```sh
set -o pipefail
dumbest-security get-format-lineage /ABS/CATALOG /ABS/KEYS domain.synthetic 91 |
  dumbest-security from-format-lineage impact-evidence potential-credential-field \
    --as-of 2026-03-03T00:00:00Z --known-at 2026-03-04T00:00:00Z
```

The effective time selects the declaration interval. The knowledge time selects which assertions were already observed and defaults to the effective time. A knowledge time before the source capture makes it unavailable for the query. The result uses one exact capture and retains partial source coverage. The [PostgreSQL export](postgres.md#synthetic-workload-references-to-format-samples) supplies the same input.

In the desktop explorer, select an observation in **Overview**, open **Evidence impact**, enter the dates and select **Evaluate**. Select a workload or sample in the result to inspect its lineage.

### Compare declared workload references over time

Use the same saved attachment to compare references from one recorded observation across a period. A reference can be active at both dates, begin, end, or begin and end during the period. Workload groups show the number of active references at each date and keep the individual relationships, including transient ones. The matched sample map identifies the exact observation supporting each sample.

```sh
set -o pipefail
dumbest-security get-format-lineage /ABS/CATALOG /ABS/KEYS domain.synthetic 91 |
  dumbest-security from-format-lineage compare-evidence-impact potential-credential-field \
    --from 2026-03-01T00:00:00Z --to 2026-03-03T00:00:00Z \
    --known-at 2026-03-04T00:00:00Z
```

`--from` must precede `--to`. The same knowledge date applies throughout and defaults to `--to`. A declaration observed after `--from` can affect the earlier count if it was already known by the cutoff and its validity covers that date. These declarations carry `learned_after_start`. A reference is active at its declared start and inactive at its declared end. Workload and sample IDs are local to the supplied capture. The partial coverage describes the scope of the comparison.

For the same comparison in **Evidence impact**, enter `--from` in **Effective at** and `--to` in **Compare to**. Leave **Known at** blank to use the end date, or enter the cutoff explicitly.

## Store synthetic format comparisons

`put-format-comparison` accepts a validated [comparison snapshot](file-profiles.md#compare-two-synthetic-captures) of up to 1 KiB on anonymous stdin. The run ID belongs to the comparison collection. Identical retries succeed and conflicting writes are refused. `list-format-comparisons` returns the capture times and positions, the shared rule version and the number of labels seen on only one side. Continue with the exclusive `next_after` cursor when more than 100 comparisons match.

For a [pair recorded with different detector rules](file-profiles.md#open-captures-from-different-detector-rules), the listing includes `earlier_rule_version` and `later_rule_version` and omits the difference counts. A page that includes at least one such pair uses summary schema version 2. Both pair versions use the same collection and run ID order.

Pipe `get-format-comparison` to `from-format-comparison changes` or the native comparison viewer to see which credential differences have an unassessed sample on the other side. The sealed readers derive these statuses from the saved evidence pair.

```sh
set -o pipefail
dumbest-security synthetic-formats-between "$earlier_at" "$earlier_file" "$later_at" "$later_file" snapshot |
  dumbest-security put-format-comparison "$catalog_dir" "$key_dir" domain.synthetic 93
dumbest-security list-format-comparisons "$catalog_dir" "$key_dir" domain.synthetic
dumbest-security get-format-comparison "$catalog_dir" "$key_dir" domain.synthetic 93 |
  dumbest-security from-format-comparison changes
```

Use the same export with `dumbest-security-desktop --format-comparison`. The export requires anonymous stdout. `verify`, read, list and encrypted `copy` revalidate the canonical comparison records. Catalogs through format 17 can still be read. An encrypted copy from an earlier format creates the comparison collection on the destination. [PostgreSQL commands](postgres.md#synthetic-format-comparisons)

## Store synthetic credential reuse reports

`put-reuse` accepts the [redacted snapshot](credential-reuse.md#reopen-redacted-evidence) of up to 8 KiB on an anonymous pipe. It checks the snapshot before opening a catalog for writing. The report retains the observation time and equality groups for positions within that batch. Use separate private catalog and key directories and the `domain.synthetic` domain.

```sh
set -o pipefail
dumbest-security synthetic-credential-reuse-file 2026-03-01T00:00:00Z synthetic-frame snapshot |
  dumbest-security put-reuse /ABS/CATALOG /ABS/KEYS domain.synthetic 92
dumbest-security list-reuse /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-reuse /ABS/CATALOG /ABS/KEYS domain.synthetic 92 |
  dumbest-security from-credential-reuse-snapshot lineage version.00
```

An identical retry succeeds. A different snapshot at the same run ID is refused. Run IDs and observation positions belong to this collection and each report has its own equality groups. `list-reuse` returns the comparison time, snapshot version, specimen count and matching pair count per report. The [paired report](credential-reuse.md#compare-two-synthetic-captures) and the [report with recorded occurrence positions](credential-reuse.md#compare-credential-literals-from-recorded-occurrences) count only pairs across the two captures. All three snapshot versions use the same catalog schema. Pages include up to 100 summaries in byte order by run ID. Supply `next_after` as the final argument to continue. Each page is a separate read and a null cursor marks the end.

`verify` checks the stored reports and encrypted `copy` preserves them. For an existing catalog on formats 2 through 6, use `copy` to create and verify a new catalog before saving reuse reports.

### Review reuse against catalog identities

`reuse-review` reads one saved synthetic reuse report and from two to 64 explicitly chosen slot and identity event pairs. Use the zero-based slot from the report and the event ID from an occurrence's identity journal. The catalog checks that the assignment was effective at that specimen's observation time and that its source scan had completed by then. Paired reports use the corresponding earlier or later specimen date. The reported `through` is the identity sequence cutoff. Pass it back to reproduce the same decisions after a backdated correction or withdrawal.

```sh
set -o pipefail
dumbest-security reuse-review DB KEYS domain.synthetic 92 --bind 0 11 --bind 2 13 |
  dumbest-security from-reuse-review
dumbest-security reuse-review DB KEYS domain.synthetic 92 --through 17 --bind 0 11 --bind 2 13 |
  dumbest-security-desktop --reuse-review
```

The CLI and desktop derive matches from the typed report for the reviewed slots. They distinguish the same declared version, different versions of one asset and different assets. A paired report compares only slots on opposite sides under the report's equality rules. The read-only review carries explicit operator associations, capture positions and numeric journal receipts alongside the redacted specimen report. It requires anonymous stdout. In SQLCipher, the event for a version 3 specimen must belong to its recorded capture and occurrence. The isolated broker exports explicitly selected reviews of versions 1 and 2 from [synthetic PostgreSQL records](postgres.md#review-reuse-against-the-identity-journal). Equality applies to the supplied specimens. Credential identity, validity and runtime use require their own evidence.

#### Resolve every recorded occurrence

For a version 3 equality report, pass `--recorded` to resolve its positions against the identity journal in the source SQLCipher catalog or a verified copy. One transaction reads the report, checks both captures' positions, completion times and candidate counts, and selects the effective decision for each occurrence at its capture time. Pass `--through N` to replay the same journal prefix after corrections. The command accepts either `--recorded` or explicit `--bind` selections.

```sh
set -o pipefail
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded |
  dumbest-security from-reuse-review
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded --through 17 |
  dumbest-security-desktop --reuse-review
```

The version 2 review projection carries a decision for every selected slot, including any withdrawal receipt, absent decision and partial coverage. `from-reuse-review` includes every equal pair in `pairs`. A null relationship means at least one identity assignment was unresolved at the capture time. `matches` contains the pairs with two effective assignments. The desktop displays the exact positions and decision status of each equal pair. Replaying a review uses the archived equality evidence and identity journal, with no source file access.

Use `export-reuse-source DB KEYS domain.synthetic REPORT EARLIER_POSTGRES_SCAN LATER_POSTGRES_SCAN` to prepare a [bound PostgreSQL review](postgres.md#review-reuse-from-two-bound-scan-captures). The command requires anonymous stdout. It reads the two portable scans from the originating encrypted catalog and checks that every selected occurrence has tracked file evidence. The destination IDs name the exact scan projections the operator has selected for import.

#### Trace declared workloads for equal occurrences

Add `--with-references` to `reuse-review --recorded` to include references from both captures in a version 3 review. The catalog reads the identity and workload attachment cutoffs in the same transaction. Each reference stays anchored to its own capture and exact occurrence. The export selects the declarations for occurrences in equal pairs and retains the receipt and declaration count for each capture.

```sh
set -o pipefail
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded --with-references |
  dumbest-security from-reuse-review
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded \
  --through 17 --references-through 8 |
  dumbest-security-desktop --reuse-review
```

The `workloads` result uses each capture's completion time as the effective date and the comparison time as the knowledge cutoff. It returns active references and counts references that had ended, were yet to start or were first observed after the comparison. The desktop labels the declared workloads beside each occurrence and shows the temporal counts on hover. The attachment cutoff is independent of the identity cutoff. An unresolved identity can still have declarations on its exact occurrence. Workload numbers are capture-local, and evidence from one side carries no claim of runtime use or impact on the other side.

#### Store a completed reuse review

In catalog format 29, `put-reuse-review` saves the typed projection from `reuse-review` under a review run ID. It accepts all three review versions on an anonymous pipe. The review run ID belongs to its own collection. The stored numbers and journal cutoffs keep the meaning they had in the producing catalog, including when a review is imported into a different catalog. Exported reviews carry claims from their producer.

```sh
set -o pipefail
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded --with-references |
  dumbest-security put-reuse-review DB KEYS domain.synthetic review-92
dumbest-security list-reuse-reviews DB KEYS domain.synthetic
dumbest-security get-reuse-review DB KEYS domain.synthetic review-92 |
  dumbest-security from-reuse-review
```

Identical retries succeed and conflicting writes are refused. `list-reuse-reviews` returns up to 100 summaries with review version, cutoff and pair counts, ordered by run ID. Pass `next_after` as the final argument to continue. `get-reuse-review` also feeds `dumbest-security-desktop --reuse-review` on an anonymous pipe. Encrypted copy and verification check the saved review. The [optional PostgreSQL broker](postgres.md#store-a-completed-reuse-review) accepts the same projection.

Use the [read-only rotation assessment](local-queries.md#review-a-rotation-using-recorded-credential-reuse) to inspect the evidence and declared workloads for one recorded slot.

## Store synthetic OpenPGP inventories

`put-openpgp ABS_DIR KEY_DIR domain.synthetic RUN` reads a [redacted OpenPGP snapshot](openpgp.md#save-and-reopen-a-redacted-inventory) on anonymous stdin. The command validates the snapshot before opening a catalog for writing. `get-openpgp` with the same arguments reopens the report for the CLI or desktop. Identical retries succeed, and different snapshots with the same run ID are refused.

`list-openpgp ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]` returns up to 100 summaries in byte order by run ID. It reports the time, encoding, entry and key counts, and Keybox coverage or verified binding counts when present. Supply the returned `next_after` as the final argument to continue. Run IDs belong to the OpenPGP collection. Key groups are local to each report. The regular scan history covers scans from its own collection.

A [paired OpenPGP report](openpgp.md#compare-two-synthetic-openpgp-captures) uses the same commands. Its summary includes the comparison time, both encodings and totals across the captures. To see the individual captures and their Keybox coverage, pipe `get-openpgp` to `from-openpgp-snapshot inventory`.

A [recorded OpenPGP inventory](openpgp.md#inventory-keys-at-recorded-file-occurrences) keeps the source capture, file ordinals and packet positions in the same archive. Its summary includes `recorded_files` and the encoding of the first selected file. Reopen the inventory for encoding and coverage per file.

A [comparison across recorded OpenPGP captures](openpgp.md#compare-openpgp-keys-across-recorded-file-captures) also preserves the later capture and file positions. Its summary includes `later_recorded_files` and the first encoding from each selection. Reopen it with the same commands and use `comparison` for the observed key groups or `bindings` for verification evidence by capture and file.

`verify` checks stored inventory snapshots, and encrypted `copy` preserves them. To add the collection to a catalog on formats 2 through 7, create and verify a copy with the latest format.

## Store OpenPGP workload comparisons

Format 30 archives the [portable comparison](openpgp.md#compare-declared-openpgp-workloads-across-captures) from `compare-openpgp-workload-reviews --snapshot`. It includes the paired key observation, both reviews and the chosen workload alignment. The capture numbers, effective and knowledge dates, and reference receipts keep the meaning they had in their producing catalogs. Use an encrypted copy to add the archive to a catalog on format 29 or earlier.

```sh
set -o pipefail
cat SYNTHETIC-COMPARISON.json |
  dumbest-security put-openpgp-workload-comparison DB KEYS domain.synthetic pgp-change
dumbest-security list-openpgp-workload-comparisons DB KEYS domain.synthetic
dumbest-security get-openpgp-workload-comparison DB KEYS domain.synthetic pgp-change |
  dumbest-security from-openpgp-workload-comparison
```

An identical retry succeeds and a different comparison for the same archive run is refused. Listing returns up to 16 redacted summaries in byte order by run ID, with each capture's dates and receipt cutoff and the count of aligned workloads. Pass `next_after` as the final argument to continue. Read, list, `verify` and encrypted `copy` revalidate the stored comparison. Pipe the export into `dumbest-security-desktop --openpgp-workload-comparison` to navigate the archived result.

## Store synthetic SSH inventories

`put-ssh ABS_DIR KEY_DIR domain.synthetic RUN` validates a [redacted SSH snapshot](ssh.md#save-and-reopen-a-redacted-inventory) on anonymous stdin before opening the catalog for writing. `get-ssh` reopens the snapshot by its run ID. Identical retries succeed and conflicting reports are refused.

```sh
set -o pipefail
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z public \
  fixtures/ssh-public-v1.txt snapshot |
  dumbest-security put-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic 94
dumbest-security list-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic 94 |
  dumbest-security from-ssh-snapshot identity entry.00
```

`list-ssh ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]` returns up to 100 summaries in byte order by run ID, with the input kind, time and counts of entries and distinct keys. Continue with `next_after` when it contains a cursor. Run IDs belong to the SSH collection and key numbers are local to the individual report. `verify` revalidates the stored reports. Encrypted `copy` includes them and creates an empty SSH collection when migrating an older catalog.

The same commands accept [two-capture SSH reports](ssh.md#compare-two-synthetic-captures) and [known-hosts reports](ssh.md#inventory-synthetic-known-hosts). For paired reports, the summary counts entries across both captures and counts each report-local key group once. `get-ssh` can stream a saved pair to `from-ssh-snapshot comparison`.

[Recorded SSH inventories](ssh.md#inventory-public-keys-at-recorded-file-occurrences) use the same commands and retain the source capture, file ordinals and line numbers in version 5. Use `from-ssh-snapshot inventory` to review those positions after reopening the report.

[Recorded SSH comparisons](ssh.md#compare-ssh-keys-across-recorded-file-captures) use version 6 and retain two capture records. Replay reports the original positions on each side under the same SSH archive and migration.

## Store synthetic X.509 reports

The [recorded certificate inventory](pki.md#inventory-certificates-at-recorded-file-occurrences) produces a version 5 snapshot with exact synthetic file occurrence and certificate positions. The version 9 inventory also records the unread encrypted safes at each PKCS#12 file. [Recorded path verification](pki.md#verify-a-path-at-recorded-file-occurrences) produces version 6 with the same source context and the verified path or CRL attribution. These snapshots use the same collection for offline replay.

`put-x509 ABS_DIR KEY_DIR domain.synthetic RUN` accepts a [redacted certificate report](pki.md#save-and-reopen-a-redacted-certificate-report) on anonymous stdin. The command validates the report before opening a catalog for writing. `get-x509` retrieves the same report for its run ID. Identical retries succeed and conflicting writes are refused.

```sh
set -o pipefail
dumbest-security synthetic-pki-file 2026-03-01T00:00:00Z /ABS/SYNTHETIC-BUNDLE snapshot |
  dumbest-security put-x509 /ABS/CATALOG /ABS/KEYS domain.synthetic 95
dumbest-security list-x509 /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-x509 /ABS/CATALOG /ABS/KEYS domain.synthetic 95 |
  dumbest-security from-x509-snapshot lineage certificate.0
```

`list-x509 ABS_DIR KEY_DIR domain.synthetic [AFTER_RUN]` returns up to 100 summaries in byte order by run ID. It reports the evaluation time, certificate and reference counts, candidate signature count and any verified path length and CRL check. A partial PKCS#12 summary includes the total unread encrypted safe count. Reopen the inventory for the counts at each recorded file ordinal. A [version 3 report](pki.md#trace-declared-consumers-of-a-verified-certificate-path) includes both a verified path and declared references. Pipe it to `from-x509-snapshot impact` to trace the stored evidence. Continue with `next_after` when a cursor is present. `verify` revalidates stored reports and `copy` preserves them. Copying an older catalog adds an empty X.509 collection while preserving the original catalog.

A [version 4 report](pki.md#attribute-crl-checks-and-review-a-revoked-path) records CRL coverage and any attributable revocations. Its summary includes a revoked certificate count. Pipe `get-x509` to `from-x509-snapshot revocation` to review the saved evidence and affected declarations.

[Review declared catalog workloads](pki.md#trace-catalog-workloads-from-a-recorded-certificate-path) for a stored version 6 report with `review-x509-workloads`. The query joins the archived proof to its original tracked scan and the selected declaration cutoff, and can emit a portable review for replay.

## Store synthetic X.509 comparisons

Format 21 stores [paired certificate reports](pki.md#compare-two-synthetic-certificate-captures) in a separate collection. The collection also accepts [version 2 comparisons](pki.md#compare-certificates-at-recorded-file-occurrences) with the original capture and file positions. Use `put-x509-comparison` to read a bounded projection from anonymous stdin. Identical retries succeed. A different comparison for an existing run is refused.

```sh
set -o pipefail
dumbest-security synthetic-pki-between 2026-03-01T00:00:00Z /ABS/EARLIER.PEM \
  2026-03-02T00:00:00Z /ABS/LATER.PEM snapshot |
  dumbest-security put-x509-comparison /ABS/CATALOG /ABS/KEYS domain.synthetic 95
dumbest-security list-x509-comparisons /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-x509-comparison /ABS/CATALOG /ABS/KEYS domain.synthetic 95 |
  dumbest-security from-x509-comparison impact key-version.0
```

Listings return up to 100 comparisons in run order with both evaluation times, certificate totals, shared public keys and identical certificates. Pass the returned `next_after` as the final argument to continue. `verify` and encrypted `copy` revalidate the canonical comparison. Copying an older catalog initializes the new collection while preserving the source.

## Store synthetic KeePass inventories

`put-keepass ABS_DIR KEY_DIR domain.synthetic RUN` validates one [redacted KeePass snapshot](vault-snapshots.md#reopen-a-redacted-keepass-snapshot) on anonymous stdin before opening the catalog for writing.

```sh
set -o pipefail
cat fixtures/keepass-snapshot-v1.json |
  dumbest-security put-keepass /ABS/CATALOG /ABS/KEYS domain.synthetic 96
dumbest-security list-keepass /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-keepass /ABS/CATALOG /ABS/KEYS domain.synthetic 96 |
  dumbest-security from-keepass-snapshot lineage occ.00.03
```

Run IDs belong to the KeePass collection. Identical retries succeed and conflicting reports at the same run ID are refused. Listing returns up to 100 summaries in byte order by run ID, with the time and group, entry, historical revision and attachment counts. Use `next_after` to continue. `verify` checks the stored snapshots. Encrypted `copy` preserves them and upgrades a pre-format-11 copy with an empty KeePass collection.

The same collection accepts the [recorded KeePass inventory](vault-snapshots.md#inventory-a-recorded-keepass-file-and-its-key-file). Its snapshot carries the producing capture and the vault and key-file positions. Use `from-keepass-snapshot source` after `get-keepass` to recover those coordinates.

The [KeePass workload review](vault-snapshots.md#review-the-declared-consumers-of-a-recorded-keepass-inventory) rechecks the archived capture and both tracked ordinals in one read transaction with the selected declaration cutoff. It reads the saved inventory and continues to work after the source files change.

## Store synthetic KeePass comparisons

`put-keepass-comparison ABS_DIR KEY_DIR domain.synthetic RUN` validates one [redacted comparison](vault-snapshots.md#compare-two-synthetic-keepass-captures) of up to 128 KiB from an anonymous pipe. Each comparison has its own run ID in the comparison collection. Identical retries succeed and the catalog refuses conflicting comparisons at the same run ID.

The archive also accepts [comparisons from recorded scans](vault-snapshots.md#compare-keepass-inventories-from-recorded-scans). Their portable records preserve both capture sequences and the file occurrence positions. `from-keepass-comparison source` replays those positions from the archived report.

```sh
set -o pipefail
cat fixtures/keepass-comparison-v1.json |
  dumbest-security put-keepass-comparison /ABS/CATALOG /ABS/KEYS domain.synthetic 97
dumbest-security list-keepass-comparisons /ABS/CATALOG /ABS/KEYS domain.synthetic
dumbest-security get-keepass-comparison /ABS/CATALOG /ABS/KEYS domain.synthetic 97 |
  dumbest-security from-keepass-comparison lineage later.entry.01 --as-of 2026-03-03T00:00:00Z
```

Listing returns up to 100 summaries in byte order by run ID. Summaries contain the capture and comparison times and the number of entries in each capture and matched across both. Supply `next_after` as the final argument to continue. `verify` checks the stored comparisons and encrypted `copy` preserves them. Copying an older catalog adds an empty comparison collection to the destination.

## Store KeePass workload comparisons

The [paired workload workflow](vault-snapshots.md#compare-declared-keepass-workloads) archives the two exact inventory reviews and explicit workload alignment in format 33. `put-keepass-workload-comparison` accepts the bounded record on an anonymous pipe. Identical retries succeed. A different record under the same archive ID causes refusal. `get-keepass-workload-comparison` reopens the original review on an anonymous pipe.

`list-keepass-workload-comparisons` returns up to 16 summaries in byte order by archive ID and includes the source positions, reference receipts and cutoffs for each capture. Pass `next_after` to continue. `verify` checks the records and `copy` preserves them. The destination of a format 32 migration starts with an empty comparison collection.

`replay-keepass-workload-comparison` checks the archive against the saved inventory comparison and both reconstructed workload reviews in one read transaction. Supply the catalog IDs of the three source reports on anonymous stdin. The original reference cutoffs are used for each review. [Replay workflow](vault-snapshots.md#replay-against-the-saved-keepass-evidence)
