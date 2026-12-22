# Experimental local PostgreSQL catalog

The default catalog remains embedded SQLCipher. Only the separate Rust executable `ds-pg-store` can use the PostgreSQL driver. There is no automatic export. The default operation stores aggregate **metadata coverage** for a numeric run ID. The optional scan operation adds two numeric timestamps and a sequence of allowlisted file profiles. Both exclude raw paths, file sizes, source names, arbitrary IDs and edges, credentials and correlation tags. Treat even counts as sensitive. Use one disposable database per synthetic domain. Do not expose a server or use an existing database.

## Reproduce the integration test

Pre-provision the PostgreSQL 17 tools and locked Rust dependencies. Run as an ordinary account in a private local checkout with a short absolute path.

```sh
DS_PG_BIN=/usr/lib/postgresql/17/bin cargo test --offline --locked -p ds-pg-store -p ds-storage --features postgres-synthetic --test broker --test lineage --test postgres_synthetic
```

The Rust harness creates fresh temporary clusters with empty listen_addresses, a private Unix socket, peer authentication, no host access and an empty inherited environment. The coverage and lineage cases provision the dedicated role and apply migrations 0003 and 0004. The lineage case adds migration 0005. The format, reuse, OpenPGP, SSH, X.509, KeePass inventory, KeePass comparison, Kubernetes snapshot and Kubernetes comparison cases apply 0006 through 0014 respectively to dedicated clusters provisioned with 0003. The storage test exercises independent schema drafts 0001 and 0002. The harness stops each cluster before cleanup.

The harness probes the planned Unix socket in its private fixture directory before running `initdb`. It closes the probe and removes the socket before starting PostgreSQL. If the environment refuses the bind, the test fails with the error kind and OS error number and the empty fixture is removed. An error after the probe is reported separately as a PostgreSQL startup failure.

## Optional synthetic scan projection

After migration 0004, use `put-scan` or `get-scan` with the same arguments as `put` or `get`. The two records commit together. A conflicting run or profile sequence is refused. Reads verify the stored summary agrees with the projection. These operations are restricted to the synthetic domain and a dedicated test database. Do not mix domains or reuse a run ID for unrelated scans.

`ds-pg-store list-scans SOCKET_DIR PORT DATABASE [AFTER_RUN]` returns up to 100 snapshot run numbers in ascending numeric order, with a `next_after` cursor when more exist. Supply that cursor as `AFTER_RUN` for the next page. Coverage-only runs are absent. Run numbers are caller-assigned, so this order makes no claim about creation time. Each page reflects its own transaction. To include a run inserted below the current cursor, start the listing again. Use `get-scan` to read and validate an individual projection.

`ds-pg-store list-scan-summaries SOCKET_DIR PORT DATABASE [AFTER_RUN]` returns up to eight validated entries in numerical run order. Each item contains the run number, normalized UTC start and completion times, and the same typed coverage summary used by SQLCipher history. The broker reconstructs each scan and checks its separately stored coverage, including the row used to detect another page. Supply `next_after` as `AFTER_RUN` to continue. A corrupt or mismatched row in that window causes refusal of the page. The command uses the existing scan migration and grants over the checked Unix socket or private TLS transport.

The scanner can emit the projection directly with `scan --snapshot TARGET...` instead of writing SQLite. `snapshot DB KEYS domain.synthetic RUN` explicitly projects an existing encrypted synthetic catalog. Both can feed the broker on an anonymous pipe. `from-snapshot catalog`, `from-snapshot lineage occ.00000` and other read-only queries accept the same record on an anonymous pipe. No path argument, URL or unbounded graph JSON is accepted as input to this reader. The SQLite and PostgreSQL readers share a Rust port.

Test the format locally without a database server using a synthetic file.

```sh
set -o pipefail
target/debug/dumbest-security scan --snapshot fixtures/graph-v1.json | target/debug/dumbest-security from-snapshot catalog
```

To list files captured without a matching filename profile, read the saved run with `get-scan` and pipe it into `from-snapshot catalog --profile unprofiled-file`. This query runs in the offline CLI and also works on the scanner's original projection.

Check both exit statuses when piping. A partial scan may still have been stored. Snapshot v1 permits at most 512 KiB, 19,999 profiles and a bounded graph. Timestamps are UTC nanoseconds since the Unix epoch. Membership in this format authorizes no trust in the producer. Anonymous pipes provide transport only. The profile order, times and counts remain sensitive. Queries reconstruct filename evidence and, with [registry 4 or later](file-profiles.md#inventory-unprofiled-files), metadata-only occurrences for unprofiled files. Per-location history and review events remain in the encrypted catalog.

## Declared workload references

Apply migration `0005_lineage.sql` in the same disposable database. `put-lineage` accepts a versioned object containing a scan projection and a list of explicit workload declarations. `get-lineage` returns the complete typed record. The broker stores the declarations in their own table with a foreign key to the scan, and commits coverage, scan and declarations together. Identical retries succeed even if field or declaration order differs. Conflicting writes are refused. `get-scan` continues to read the base scan from either kind of run.

```sh
set -o pipefail
cat fixtures/scan-lineage-v1.json |
  ds-pg-store put-lineage /ABS/SOCKET_DIR 55436 postgres 41
ds-pg-store get-lineage /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-lineage-snapshot lineage occ.00000 --as-of 2023-11-14T22:13:23Z
```

Each declaration supplies a positive workload number and a zero-based occurrence position in that scan. `observed_ns` is the recorded observation instant and must be at or after scan completion. `valid_from_ns` and optional `valid_to_ns` set an inclusive start and exclusive end. The query requires explicit timestamp evidence and counts source coverage as incomplete. A declaration means that a workload was recorded as referencing the candidate. Actual consumption, authentication, deployment and credential identity remain unverified.

The wire contract accepts 1 to 128 distinct workload and occurrence pairs, up to 544 KiB in total. The declaration column is limited to 32 KiB. The result uses generated node and edge IDs with one relation type, `REFERENCES`, and declared confidence. The projection omits names, paths, local IDs, file sizes, review events, identity journals and correlation tags. An existing SQLCipher scan can supply the base with `dumbest-security lineage-snapshot DB KEYS domain.synthetic RUN`. It uses positions from the selected scan and its `completed_ns` as the minimum `observed_ns`. SQLCipher catalogs from format 5 onward can [store and export the same projection](catalog.md#store-portable-workload-references) against a matching saved scan.

In a trusted local Wayland session, the native viewer accepts the same record on stdin with `dumbest-security-desktop --lineage-snapshot`. Select `occ.00000` in the fixture and compare `2023-11-14T22:13:23Z` with `2023-11-14T22:13:25Z` to see workload 7's reference ending and workload 9's reference taking effect.

### Replay capture lineage at an attachment cutoff

Apply the workload receipt migrations `0017_identity_journal.sql` and `0018_workload_receipts.sql` after the scan and lineage migrations. Use `put-lineage-with-receipt` to commit the scan, declarations and attachment sequence in one transaction. It accepts the same projection as `put-lineage` and returns `stored` and `sequence`. An identical retry returns the saved sequence, including for a declaration already attached by a separate command. A conflicting declaration or failed attachment rolls back the transaction.

The capture command reads the selected scan, committed receipt head and applicable declaration set in one SQL statement. Pass the sequence from the write receipt to replay that prefix after later attachments.

```sh
set -o pipefail
cat fixtures/scan-lineage-v1.json |
  ds-pg-store put-lineage-with-receipt /ABS/SOCKET_DIR 55436 postgres 41
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store capture-lineage-snapshot /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-capture-lineage-snapshot timeline occ.00000 \
    2023-11-14T22:13:23Z 2023-11-14T22:13:25Z
```

The example assumes an empty receipt journal. Omit `references_through` to use the current committed head. At cutoff zero, or before the selected scan's receipt, the projection contains the scan alone. A cutoff beyond the committed journal causes refusal. The `source` query reports metadata coverage, the requested cutoff and the receipt in the export. Receipt numbers belong to the producing catalog. For declarations already staged with `put-lineage`, `attach-workload-references` still publishes their receipt.

The broker uses anonymous pipes and validates the bounded request before connecting. The export contains the allowlisted scan metadata and declarations, with no source paths, source content or protected comparison tags. The sealed viewer reconstructs the lineage graph and applies the requested dates locally.

### Browse the workload attachment journal

Use the scan, lineage and workload receipt migrations for the same synthetic database. The broker reads the journal with the existing grant checks over the Unix socket or private TLS transport.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store workload-receipt-page "$socket_dir" "$port" "$database" |
  dumbest-security from-workload-receipt-page
```

The `capture` field is the PostgreSQL scan ID. Batches prepared with `put-lineage` appear only after attachment assigns a receipt. Use `through` and `next_after` to continue at the same prefix as in [SQLCipher](catalog.md#browse-the-workload-attachment-journal). The request and response use anonymous pipes. A bad source record, invalid declaration batch or gap in the requested page causes refusal.

### Compare declared workload references across captures

Use `compare-capture-lineage` with the [same comparison request as SQLCipher](catalog.md#compare-declared-workload-references-across-two-captures), using the PostgreSQL scan IDs as canonical decimal strings in `earlier.run` and `later.run`. Capture completion times establish their order. The integers used to register the scans are independent of that chronology. The broker reads both scans and their receipts at one statement snapshot with the existing grant checks and the workload receipt migrations.

```sh
set -o pipefail
cat comparison-request.json |
  ds-pg-store compare-capture-lineage /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-capture-lineage-comparison report
```

The portable comparison uses selected profile metadata, redacted declarations and numeric alignments. It also opens in the offline CLI and desktop. The receipt prefix is local to the catalog that created the comparison. The same broker operation is available over the checked private TLS transport.

### Archive a capture lineage comparison

Apply `0039_capture_lineage_comparison.sql` as owner after the [scan and workload receipt migrations](#replay-capture-lineage-at-an-attachment-cutoff). Use the same numerical capture IDs and comparison request as for the unarchived query. The broker binds the archive to the two scan rows in the same transaction. The cutoff stays fixed on a matching retry, even after the journal advances.

```sh
set -o pipefail
cat comparison-request.json |
  ds-pg-store save-capture-lineage-comparison /ABS/SOCKET_DIR 55436 postgres 61

ds-pg-store get-capture-lineage-comparison /ABS/SOCKET_DIR 55436 postgres 61 |
  dumbest-security from-capture-lineage-comparison report
```

`list-capture-lineage-comparisons SOCKET_DIR PORT DATABASE [AFTER_ARCHIVE]` returns up to four summaries in ascending numerical archive ID order. The broker verifies each comparison and the continuation row against their source scans before returning the page. A conflict or inconsistency is refused. Both source foreign keys and the archive role's SELECT and INSERT grants are checked over the Unix socket and private TLS transports. [SQLCipher archive](catalog.md#archive-a-capture-lineage-comparison)

## Archive a possible move review

Apply `0031_move_review_archive.sql` after `0003_coverage.sql` in the disposable database. Use the broker to archive a [redacted move review page](catalog.md#inspect-the-captures-behind-a-possible-move) from a trusted source catalog. Use a distinct numeric archive ID per page. The producer's capture IDs remain scoped to that catalog.

~~~sh
set -o pipefail
dumbest-security move-review DB KEYS domain.synthetic FIRST occ.00000 SECOND occ.00000 --snapshot |
  ds-pg-store put-move-review /ABS/SOCKET_DIR 55436 postgres 61

ds-pg-store list-move-reviews /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-move-review /ABS/SOCKET_DIR 55436 postgres 61 |
  dumbest-security-desktop --move-review
~~~

The broker stores the review as immutable evidence from the source catalog. The offline readers derive the assessment from the archived page, including any gaps and its original continuation cursor. The same operations work with the checked private TLS broker. Identical retries succeed and conflicts leave the saved page intact.

## Capture impact from archived occurrence formats

Apply `0024_occurrence_formats.sql` after `0004_scan.sql` to enable observation imports. For impact queries also apply `0005_lineage.sql`, `0017_identity_journal.sql` and `0018_workload_receipts.sql`. Use a dedicated synthetic database. The example joins workload references to observations exported from an existing [encrypted capture](catalog.md#observe-format-evidence-at-a-recorded-occurrence).

```sh
set -o pipefail
dumbest-security get-lineage DB KEYS domain.synthetic SCAN |
  ds-pg-store put-lineage-with-receipt /ABS/SOCKET_DIR 55436 postgres 41
dumbest-security export-occurrence-formats DB KEYS domain.synthetic SCAN -- occ.00000 |
  ds-pg-store put-occurrence-formats /ABS/SOCKET_DIR 55436 postgres 41

printf '%s\n' '{"schema_version":1,"label":"credential-value-literal","as_of":"2099-06-03T00:00:00Z"}' |
  ds-pg-store capture-format-impact /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-capture-format-impact
```

Use the same source capture for both exports. Select 1 to 128 distinct occurrence IDs with archived observations. The export can select an earlier observation cutoff with `--through N` before `--`. It reads the stored scan and observations in one transaction. Each batch carries the portable scan, ordinals, source observation sequence numbers and typed sample evidence. Paths, source bytes, local run names and file-version tags stay in SQLCipher and the local workers.

The broker checks the entire redacted scan against the archived run before inserting any row. Use a single trusted source catalog per numeric run. The matching projection anchors positions and dates and relies on the operator to establish provenance. Retrying an identical observation returns its original PostgreSQL sequence. A different observation for the same run and source sequence refuses the whole batch. The sequences in the reply follow occurrence order, then source sequence for multiple revisions of an occurrence.

### Archive all format revisions from a SQLCipher capture

Archive the portable scan under the destination run before importing pages. The [eligibility export](#review-archived-occurrence-formats-across-a-capture) supplies the exact scan projection even for a capture without observations.

```sh
set -o pipefail
dumbest-security export-occurrence-format-page DB KEYS domain.synthetic SCAN |
  ds-pg-store put-occurrence-format-page /ABS/SOCKET_DIR 55436 postgres 41
```

Each page carries up to 128 revisions in occurrence ordinal and original sequence order. The broker returns `source_through`, `next_after` and the assigned PostgreSQL sequences after the page commits. To continue, pass `--through SOURCE_THROUGH --after ORDINAL SOURCE_SEQUENCE` using the previous receipt's cutoff and cursor. Keep the source capture and destination run fixed for the transfer. A null `next_after` marks the final page. If a receipt is lost, resend the same page. Its observations retain their original destination sequences and the same continuation cursor.

The exporter verifies the cursor against the archived occurrence and reads the page and its lookahead in one SQLCipher transaction. The cutoff excludes later observations even when they concern an occurrence that appears on a following page. The broker checks the entire archived scan even for an empty page. It uses the same atomic import as the explicit selection command and requires no additional relations or grants.

### Query the archived observations

The query chooses the highest source sequence for each target among observations visible at the PostgreSQL cutoff. An older import arriving later therefore preserves the current observation. The query pins both the observation and reference cutoffs in a single transaction. Include `through` and `references_through` in the JSON request to replay a prefix using the values from the PostgreSQL report. Set `known_at` to bound the dates of the evidence independently of `as_of`. The result includes every declared target, with missing and later observations counted separately. PostgreSQL capture IDs identify runs in that database. Workload numbers are local to each capture.

Add `"second_label":"credential-value-literal"` alongside a distinct `label` such as `cargo-registry-credentials` to require both observations on one sample. Both the capture and shared comparison requests support this field. The broker validates both labels before opening the database session. Paired projections and comparisons use schema version 2.

Add `"profile":"dotenv"` to the impact request, including the nested impact request for a group, or to the shared comparison request. Scoped projections use schema version 3. The declaration receipt stays complete, and the broker reads observation samples only for positions with the selected saved profile. For a comparison, align workloads with declarations visible in the selected profile on both sides.

The same operations work with the checked private TLS broker. Pipe the impact projection to `dumbest-security-desktop --capture-format-impact` to view the evidence in a trusted local Wayland session. [Local impact semantics](catalog.md#evaluate-all-declared-consumers-in-a-capture)

Supply two projections and an explicit workload alignment to the [offline capture impact comparison](catalog.md#compare-impact-across-two-captures). The comparison reader uses the cutoffs returned by each query.

### Evaluate impact across stored captures

```sh
printf '%s\n' '{"runs":["41","42"],"impact":{"schema_version":1,"label":"credential-value-literal","as_of":"2099-06-03T00:00:00Z"}}' |
  ds-pg-store capture-format-impact-set /ABS/SOCKET_DIR 55436 postgres | jq .
```

Supply 2 to 512 distinct canonical numeric run IDs and one impact request. The broker validates the request before connecting. It reads the same archive relations as single-capture impact and pins both journal cutoffs in a repeatable-read transaction. The response retains each capture's workload numbers, occurrence matches and coverage in the supplied order. Reuse its cutoffs as `impact.through` and `impact.references_through` to replay the selection. Set the top-level `snapshot` field to `true` to export the bounded evidence projection. Pipe it to `dumbest-security from-capture-format-impact-set` or `dumbest-security-desktop --capture-format-impact-set`. [SQLite grouped impact](catalog.md#evaluate-impact-across-selected-captures)

### Compare capture impact with shared cutoffs

Archive both captures, their workload declarations and their occurrence format observations using the commands above. Choose two distinct numeric run IDs from the same broker.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"label":"credential-value-literal","earlier":{"run":"41","as_of":"2099-06-03T00:00:00Z"},"later":{"run":"72","as_of":"2099-06-04T00:00:00Z"},"alignment":{"workloads":[{"earlier":7,"later":12}]}}' |
  ds-pg-store compare-capture-format-impact /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-capture-format-impact-comparison
~~~

Both runs are in the request. Each endpoint can supply **known_at** independently. The broker validates both stored scans and pins the observation and reference heads in one statement. Both impact projections use those prefixes. Set **through** and **references_through** to the values in a previous report to replay the same comparison. The shared request also works with the private TLS broker. Pipe its bounded result to **dumbest-security-desktop --capture-format-impact-comparison** for the native view. [Alignment and report semantics](catalog.md#compare-impact-across-two-captures)

### Archive a capture impact comparison

Apply `0033_capture_impact_comparison.sql` as owner after `0003_coverage.sql` in the dedicated synthetic database. The archive accepts the typed projection from either catalog or from the sealed comparison of two projections. Choose a numeric archive ID. The stored capture IDs and journal cutoffs keep their producer's meaning. Only explicitly selected comparisons go through the pipe.

~~~sh
set -o pipefail
dumbest-security get-capture-format-impact-comparison DB KEYS domain.synthetic review-1 |
  ds-pg-store put-capture-format-impact-comparison /ABS/SOCKET_DIR 55436 postgres 501

ds-pg-store list-capture-format-impact-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-capture-format-impact-comparison /ABS/SOCKET_DIR 55436 postgres 501 |
  dumbest-security from-capture-format-impact-comparison
~~~

Identical retries succeed and conflicting records cause refusal. Retrieval and listing validate canonical stored bytes. Only the archive relation is needed to reopen the report. It grants the isolated role SELECT and INSERT. The same operations work with the checked private TLS broker. [Local archive and replay](catalog.md#archive-a-capture-impact-comparison)

When both captures belong to this PostgreSQL catalog, `save-capture-format-impact-comparison` accepts the same request as `compare-capture-format-impact` plus a numeric archive ID. It builds and saves the comparison in one transaction. The response includes both pinned journal cutoffs. An identical request with omitted cutoffs reuses the saved prefix, including after a later import. Supplying a different cutoff or workload alignment under the same archive ID causes refusal.

```sh
set -o pipefail
cat comparison-request.json |
  ds-pg-store save-capture-format-impact-comparison /ABS/SOCKET_DIR 55436 postgres 502
ds-pg-store replay-capture-format-impact-comparison /ABS/SOCKET_DIR 55436 postgres 502 |
  dumbest-security from-capture-format-impact-comparison
```

`replay-capture-format-impact-comparison` checks the archive and source relations in one transaction, reconstructs the two views at the saved observation and workload receipt cutoffs, and exports the comparison after an exact match. A missing source, a changed observation or reference, or different cutoffs between the endpoints causes refusal. The existing `get` command opens a transferred report using only the archive. Use the same isolated catalog and the same migrations required by the original comparison.

## Replay and transfer an occurrence's format history

Use the existing `0024_occurrence_formats.sql` migration and a previously archived scan. Read the history of one occurrence by its numeric ordinal. Each page contains up to 16 observations in ascending source sequence, with the PostgreSQL receipt for each observation. The page records the visible import cutoff in `through`. For the next page, send that same `through` and use `next_after` as `after`. A later import affects a new cutoff and the original source sequence determines its position in that view.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"ordinal":0}' |
  ds-pg-store occurrence-format-history /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security-desktop --occurrence-format-history
```

Select the latest visible observation by ordinal or include its original `source_sequence` to select an exact revision. Requests can select up to 128 observations. Select multiple revisions of one ordinal by giving an exact source sequence for each revision. The broker pins the import cutoff and refuses the complete export if any selection is unavailable there. One revision per occurrence uses batch version 1. Multiple revisions of an occurrence use version 2 and preserve ordering by ordinal and source sequence.

```sh
printf '%s\n' '{"schema_version":1,"through":24,"selections":[{"ordinal":0,"source_sequence":10},{"ordinal":0,"source_sequence":12}]}' |
  ds-pg-store export-occurrence-formats /ABS/SOURCE_SOCKET_DIR 55436 postgres 41 |
  ds-pg-store put-occurrence-formats /ABS/DESTINATION_SOCKET_DIR 55436 postgres 72
```

Archive the same portable scan at the destination before transferring observations. The destination assigns its own import receipts and preserves the original source sequences. Use a single trusted source catalog per archived run. The isolated private TLS broker supports the same typed requests.

### Review a file history from archived observations

Export a [version 1 file object history](catalog.md#follow-a-recorded-file-object) from SQLCipher. Import each represented capture with `put-scan` and its selected observations with `put-occurrence-formats`. These operations use migrations `0003_coverage.sql`, `0004_scan.sql` and `0024_occurrence_formats.sql`. Use `export-occurrence-eligibility` to obtain the exact saved scan projection in its `scan` field, including for a capture without observations.

The request maps the producer's origin and every returned capture to distinct destination runs in page order. For example, use the following mapping for a page with origin 17 and a single later capture 18.

```sh
set -o pipefail
dumbest-security file-object-history-snapshot DB KEYS domain.synthetic origin occ.00000 |
  jq -c '{schema_version:1,history:.,runs:[{capture:17,run:41},{capture:18,run:72}]}' |
  ds-pg-store review-file-object-history "$socket_dir" "$port" "$database" |
  dumbest-security from-file-object-history
```

In one read transaction the broker checks capture time, coverage, registry, candidate count and each selected occurrence's profile against the bound scans. The broker keeps the producer's original location and object outcomes and attaches the latest imported sample by source sequence for each position. The result uses the same version 5 page as the SQLCipher reader, with separate samples for the original location and the moved object. An empty annotation means no matching sample was visible in the destination import prefix.

For another page, retain the original capture cutoff and pass the producer's `next_after` to `file-object-history-snapshot` with `--after`. Map that page's captures and pass the original result's `verified_formats.through` as `through` in the broker request. This pins PostgreSQL's evidence selection even after more observations arrive. The output also works with `dumbest-security-desktop --file-object-history`.

#### Include identity decisions beside the archived observations

Apply `0017_identity_journal.sql` and use `put-identity-event` to declare membership against each intended destination run and exact occurrence. Add `"identity":{"effective_at":"2026-03-06T00:00:00Z"}` to the history request. The broker reads the origin, the old location and the matched object at its new location independently. A returned declaration describes the saved membership of that occurrence. The file-object outcomes retain the producer's original evidence.

Use the returned `origin_decision.through` as `identity.through` and `verified_formats.through` as top-level `through` to continue or replay the review. The two sequences belong to distinct PostgreSQL journals. Use the same `identity.effective_at` on every page. The broker reads both cutoffs and the bound scans in one repeatable-read transaction. Each decision refers to the producer's capture sequence in the history page, while its event, asset and version IDs belong to the destination journal. A decision with `declaration:null` represents an occurrence without a visible declaration. A withdrawal retains its receipt with asset and version zero.

#### Compare declared formats beside verified observations

Apply `0006_formats.sql` and `0019_identity_format_evidence.sql` for the [format declaration journal](#attach-format-evidence-to-an-identity-event). Add `"format_evidence":{}` to a file history request that includes `identity`. The broker resolves the latest effective format declaration for each selected identity event at the same `identity.effective_at`. The version 5 page carries the format declaration's sample and sequence, alongside the verified occurrence evidence. A missing declaration has no receipt. A withdrawn declaration retains its receipt with a null sample.

Continue or replay with `format_evidence.through` from the returned declaration history, `identity.through` from `origin_decision.through`, and the top-level `through` from `verified_formats.through`. The broker reads all three cutoffs in the same repeatable-read transaction. The CLI and desktop use the archived samples for the corresponding format and verified-format comparisons. [File history format evidence](catalog.md#compare-declared-format-evidence-in-file-history)

## Review archived occurrence formats across a capture

Apply `0027_occurrence_eligibility.sql` after `0004_scan.sql` and apply `0024_occurrence_formats.sql` for observation imports. Archive the same scan first. Export its read eligibility from SQLCipher and import it explicitly under the archived run number.

```sh
set -o pipefail
dumbest-security export-occurrence-eligibility DB KEYS domain.synthetic SCAN |
  ds-pg-store put-occurrence-eligibility /ABS/SOCKET_DIR 55436 postgres 41

printf '%s\n' '{"schema_version":1,"assess":"credential-value-literal"}' |
  ds-pg-store review-occurrence-formats /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-occurrence-format-review credential-coverage credential-value-literal
```

The eligibility projection contains the redacted scan and one code per ordinal. `u` denotes an untracked version, `w` a tracked file within the whole-file read limit and `h` a tracked file above that limit. The read limit for this projection is 8,192 bytes. The broker compares the full scan to the archived projection. It accepts identical retries and refuses a different map for the same run. Use a single trusted producer per run. Paths, exact sizes, file-version tags and source bytes stay in SQLCipher and the local scanner.

An `h` occurrence can have a header observation or an [explicit extended Terraform state observation](catalog.md#observe-larger-terraform-state-files). The latter carries its read marker in the typed sample. The broker counts the actual read extent at the requested cutoff and keeps the original eligibility map for earlier observations.

A review requires an eligibility map. Its coverage and optional `assess` counts span the capture. Each page contains up to 16 occurrences in ordinal order. To choose only pending whole-file reads, send `"filter":{"kind":"awaiting_observation"}`. To choose an exact observation label, send `"filter":{"kind":"evidence","label":"json-object"}`. The default filter includes every occurrence. Keep the same filter and `through` when passing `window.next_after` as `after` in the next request. The broker pins the PostgreSQL import cutoff and selects the highest source sequence visible for each occurrence. A late import of older evidence leaves the newer source observation selected.

Send `"assess_all":true` for the [nine credential assessments](catalog.md#assess-all-credential-rules-in-one-capture) at the same import cutoff. If the request selects an inventory profile, the broker also counts the selected profile separately for each rule. The version 7 page opens with `from-occurrence-format-review credential-survey` or the native desktop review. Use one of `assess` and `assess_all` per request.

Use `"filter":{"kind":"profile","profile":"unprofiled-file"}` to select an inventory profile. Add `"observation":{"kind":"awaiting_observation"}` or `"observation":{"kind":"evidence","label":"json-object"}` inside that filter to select a state or label within the profile. The version 5 page retains separate `profile_coverage` totals for all occurrences of the selected profile, with the same cutoff on each page. The unfiltered review and earlier page versions retain their existing fields.

Send `{"kind":"evidence_pair","first":"cargo-registry-credentials","second":"credential-value-literal"}` as the filter or as the `observation` within a profile filter. Both distinct labels must appear in the same selected observation. The broker validates both labels before opening the database session and applies the filter before pagination. Paired filters use page schema 6 and preserve the coverage totals.

For an [incomplete-read review](catalog.md#find-file-reads-that-need-follow-up), send `{"kind":"read_gap","gap":"any"}` as the filter or as the `observation` within a profile filter. Use `awaiting_observation`, `above_read_limit`, `file_version_unavailable` or `prefix_only` to select one reason. The broker counts the selected header-only observations at the same import cutoff and returns a version 8 page. Replay it with `from-occurrence-format-review read-gaps` to obtain the total and the reasons for the file positions on that page.

Send `"count_matches":true` with an evidence filter or evidence pair. This works inside a profile filter as well. The broker counts the matching occurrences and header-only matches at the pinned import cutoff and includes the count preceding the current page. Open the version 9 page with `from-occurrence-format-review evidence-matches` or the desktop. [Count matching occurrences](catalog.md#count-every-occurrence-matching-an-evidence-filter)

To include workload references, also apply migrations `0005_lineage.sql`, `0017_identity_journal.sql` and `0018_workload_receipts.sql`. Archive and attach the declarations as in the [capture impact example](#capture-impact-from-archived-occurrence-formats). Send `"with_references":true` in the review request and retain the returned `workload_references.through` as `references_through` for subsequent pages. A review with references pins both cutoffs in the same statement. An observation whose whole-file or prefix status conflicts with the eligibility map causes refusal.

The same typed request works through the isolated TLS broker. Both paths return the [existing occurrence review page](catalog.md#review-format-evidence-across-a-capture). Use `from-occurrence-format-review` for offline coverage or impact, or pipe the page to `dumbest-security-desktop --occurrence-format-review`.

### Review content coverage across archived captures

Archive the scan, eligibility map and any selected observations for each capture using the commands above. Then pass the numeric run IDs to the broker over an anonymous pipe.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"runs":["41","42"]}' |
  ds-pg-store capture-format-coverage /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security-desktop --capture-format-coverage
```

Select up to 512 distinct run IDs. The broker pins one PostgreSQL import cutoff in a repeatable-read transaction and returns the same [typed coverage snapshot as SQLCipher](catalog.md#review-saved-format-coverage), in the supplied capture order. It counts only the highest visible source revision per occurrence. Each sample must match the capture's eligibility map before it contributes to the complete-read or header-only counts. A missing map or inconsistent observation refuses the report. Supply `through` from the returned snapshot to repeat the query at the same PostgreSQL import cutoff.

Use schema version 2 with a canonical `profile` label to include coverage for that saved profile alongside the totals. For example, send `{"schema_version":2,"runs":["41","42"],"profile":"unprofiled-file"}` through the same pipe. The broker requires the profile to be available in each archived scan's registry. Both sets of counts share the same cutoff.

## Compare archived formats after explicitly aligning occurrences

Apply `0003_coverage.sql`, `0004_scan.sql` and `0024_occurrence_formats.sql` before archiving both scans and their observations. The request uses the two PostgreSQL run numbers. Each endpoint selects an ordinal and optionally an exact source sequence. Choose the earlier and later captures by completion time. The broker pins one import cutoff across both selections and returns the same comparison snapshot format as the [encrypted catalog](catalog.md#compare-explicitly-aligned-archived-occurrences).

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"41","later":"72","credential_rule":"credential-value-literal","pairs":[{"earlier":{"ordinal":0,"source_sequence":10},"later":{"ordinal":2}}]}' |
  ds-pg-store compare-occurrence-formats /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-occurrence-format-comparison
```

An ordinal alone selects the latest source sequence visible at the import cutoff. Retain `through` from the snapshot to reproduce that selection after more imports. The snapshot keeps the receipts and original source sequences distinct. The requested pairs are explicit associations between capture-local positions. The offline CLI and desktop report comparable label changes, missing observations and unavailable comparisons using the recorded detector version and read coverage. The same request works through the checked private TLS broker.

Set `"with_references":true` to include declarations attached to the exact selected occurrences. Apply migrations `0005_lineage.sql`, `0017_identity_journal.sql` and `0018_workload_receipts.sql` and attach the declarations to both archived scans. The broker reads both journals in one repeatable-read transaction. Use the reported reference cutoff as `references_through` in the next request, alongside `through` for the format journal. The sealed reader reports each capture's receipt, total declaration count and the declarations for each selected position.

For an effective-date view, pass `--reference-times FIRST_AT SECOND_AT` and optionally `--references-known-at RFC3339` to the [sealed reader](catalog.md#compare-explicitly-aligned-archived-occurrences). The same archived snapshot supports multiple date selections locally after the broker returns it.

## Synthetic format reports

Apply migration `0006_formats.sql` after `0003_coverage.sql` in the disposable database. `put-format` accepts the same bounded report as the [SQLCipher format reader](catalog.md#store-synthetic-format-reports). The worker validates the version, format and credential pattern evidence, coverage and omission counts, filename profile labels, prefix mask and sample window before sending a fresh record to PostgreSQL. The existing table accepts snapshot versions 1 through 8 via the broker. `get-format` reads and revalidates the stored report. Format report numbers belong to a separate collection. Identical retries succeed and conflicting writes are refused.

```sh
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z --with-profiles -- fixtures |
  ds-pg-store put-format /ABS/SOCKET_DIR 55436 postgres 91
ds-pg-store list-formats /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-format /ABS/SOCKET_DIR 55436 postgres 91 |
  dumbest-security from-format-snapshot overview
```

The role has SELECT and INSERT on the dedicated table. The broker checks its schema, privileges and primary key under the same relation lock as the read or write. The report contains only bounded synthetic evidence and aggregate counts.

`ds-pg-store list-formats SOCKET_DIR PORT DATABASE [AFTER_RUN]` uses the same summary and cursor fields as SQLCipher. Pages contain up to 100 summaries in ascending numerical run order. Supply `next_after` to continue. The broker validates every report read for the page before returning the summaries.

Two `get-format` exports can feed the [offline format comparison](file-profiles.md#compare-two-synthetic-captures). The scanner and comparison reader use the same bounded report format in Unix socket and private TCP mode.

## Synthetic workload references to format samples

Apply `0021_format_lineage.sql` after `0006_formats.sql` in the disposable database. Save the format report with `put-format` before attaching declarations. The broker checks both relations and the foreign key. It accepts a typed projection from `bind-format-references` on an anonymous pipe and compares the embedded report to the saved capture.

```sh
set -o pipefail
{
  ds-pg-store get-format /ABS/SOCKET_DIR 55436 postgres 91
  printf '%s\n' '[{"workload":7,"occurrence":0,"observed_ns":1772323200000000000,"valid_from_ns":1772323200000000000}]'
} | dumbest-security bind-format-references |
  ds-pg-store put-format-lineage /ABS/SOCKET_DIR 55436 postgres 91
ds-pg-store get-format-lineage /ABS/SOCKET_DIR 55436 postgres 91 |
  dumbest-security from-format-lineage impact sample.00
```

The same commands work on the checked Unix socket and private TLS routes. The report's run number identifies the attachment. Readback checks canonical bytes and equality to the saved report. An identical retry succeeds. A missing capture, a different report or a different declaration set for the same run is refused.

Pipe `get-format-lineage` to the offline `impact-evidence` query to group workload references by a recorded format or credential observation and date. [Evidence queries](catalog.md#trace-declared-workloads-from-a-format-observation)

The same collection accepts systemd projections through version 4. Save the base format report under the same run ID. The broker receives the bounded typed result and coverage only. [Systemd projections](catalog.md#link-systemd-credential-declarations-to-selected-files)

Version 5 uses the same commands for Compose secret-file references. Reopening retains the service or build provenance and the source coverage. The offline reader uses the exact base capture to reconstruct those links. [Compose secret references](catalog.md#link-compose-secret-declarations-to-selected-files)

Version 6 adds Compose build recipe positions and coverage to that record. The broker validates the combined references and exact base report through the same collection. Use `--include-build-files` when capturing the manifest. [Compose build references](catalog.md#link-compose-builds-to-selected-dockerfiles)

Version 7 adds bounded secret mount counts to existing build secret references. The broker checks the recipe position and recorded format, the presence of the source reference and coverage limits. The same collections store the capture and its temporal comparison. [Dockerfile secret mounts](catalog.md#link-dockerfile-secret-mounts-to-selected-sources)

Version 8 includes service environment file references and coverage. The broker validates selected positions and the union of environment file, secret and build references using the same base report. It stores only the typed projection. [Compose environment file references](catalog.md#link-compose-environment-files-to-services)

Version 9 stores scoped npm client certificate and key declarations in the same collection. The broker checks the exact base format report and the agreement between each selected position and its declared edge. The offline reader opens the saved roles and link coverage with `from-format-lineage npm-coverage`. [npm client file references](catalog.md#link-npm-client-certificate-and-key-declarations)

Version 10 carries the capture summary and one distinct occurrence ordinal per sample from the local tracked scan. The broker checks the mapping length, uniqueness and bounds, then preserves the producer's numbers in sample order on replay. The destination run identifies the stored report. The source capture identifies the original scan in its producing SQLCipher catalog. [Recorded npm file versions](catalog.md#link-npm-declarations-to-recorded-file-versions)

Versions 11 and 12 carry kubeconfig context bindings with opaque entry positions and static file roles. Version 12 also carries the producer's recorded occurrence mapping. Both use the same validated format lineage collection. The offline coverage query is `from-format-lineage kubeconfig-coverage`. [Kubeconfig file references](catalog.md#link-kubeconfig-contexts-to-selected-files)

Versions 13 and 14 carry Maven private key declarations and the positions of matching files. The broker validates each key binding against the base format capture. Version 14 also carries the archived source scan's occurrence positions. [Maven file references](catalog.md#link-maven-servers-to-recorded-key-files)

Versions 15 and 16 carry pip TLS file bindings by fixed configuration section and role. Version 16 includes the recorded occurrences and can be bound to the exact scan. [Pip TLS file references](catalog.md#link-pip-tls-settings-to-selected-files)

Export two stored systemd projections with `get-format-lineage` and feed the earlier report, the later report and their numeric alignment to the offline [systemd comparison](catalog.md#compare-systemd-references-across-two-captures).
The same export also supports the [offline comparison over a period](catalog.md#compare-declared-workload-references-over-time).

### Archive an AWS profile comparison

Apply `0040_aws_profile_comparison.sql` as owner after the format and format lineage migrations `0006_formats.sql` and `0021_format_lineage.sql`. Save the two AWS format lineage reports and their base snapshots under distinct numeric report IDs. The request names those IDs in capture order and gives the profile alignment.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"91","later":"92","alignment":{"profiles":[{"earlier":0,"later":0}]}}' |
  ds-pg-store save-aws-profile-comparison /ABS/SOCKET_DIR 55436 postgres 61

ds-pg-store list-aws-profile-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-aws-profile-comparison /ABS/SOCKET_DIR 55436 postgres 61 |
  dumbest-security from-aws-profile-comparison
```

The broker checks the two foreign keys and the archive role's SELECT and INSERT grants. Reads and lists verify each archive and its two reports and base snapshots in one SQL statement. Listing returns up to four summaries in numerical archive ID order and verifies the continuation row. An identical retry succeeds and a conflicting request is refused. [SQLCipher archive](catalog.md#archive-an-aws-profile-comparison)

### Bind recorded format lineage to a scan

Apply `0032_format_lineage_source.sql` as owner after `0004_scan.sql` and `0021_format_lineage.sql` in the dedicated synthetic database. Export the exact scan that produced the recorded report, then bind the archived report to that scan. The numeric IDs below address the destination scan and report respectively.

~~~sh
set -o pipefail
dumbest-security snapshot "$catalog_dir" "$key_dir" domain.synthetic npm-scan |
  ds-pg-store put-scan "$socket_dir" "$port" "$database" 71
dumbest-security export-format-lineage-source "$catalog_dir" "$key_dir" domain.synthetic npm-report 71 |
  ds-pg-store put-format-lineage-source "$socket_dir" "$port" "$database" 501
ds-pg-store get-format-lineage-source "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-format-lineage-source npm-coverage
~~~

The broker compares the entire supplied portable scan with the stored scan. The base format, lineage attachment and binding commit together. Identical retries succeed and conflicting reports or scan IDs are refused. Reopening checks both foreign keys, the typed scan and the report's recorded occurrence mapping. The coverage reader shows the destination scan ID and the filename profiles in sample order alongside the producer's capture and occurrence numbers. The same reader supports the existing offline impact queries.

For kubeconfig, use the archived version 12 report and replay with `from-format-lineage-source kubeconfig-coverage`. The output preserves context positions and their static role evidence alongside the original source occurrences.

For Apache TLS, replay the archived version 40 report with `from-format-lineage-source apache-tls-coverage`. The replay includes the directive scopes, file roles and original occurrence positions. Proxy file roles require detector rule 69 or newer. Use the same source with `impact sample.01` to trace the corresponding file dependency.

For NGINX TLS, replay the bound version 44 report with `from-format-lineage-source nginx-tls-coverage`. It retains the original occurrence and block positions and the distinct server and proxy file roles. The proxy roles require detector rule 68 or newer.

For OpenVPN, replay the bound version 52 report with `from-format-lineage-source openvpn-coverage`. The report retains connection positions, file roles and static resolution states alongside the original scan ordinals. [OpenVPN declarations](catalog.md#link-openvpn-declarations-to-selected-files)

For NetworkManager, replay the bound version 54 report with `from-format-lineage-source networkmanager-coverage`. The report retains static file roles and opaque scan ordinals. [NetworkManager declarations](catalog.md#link-networkmanager-declarations-to-selected-files)

To compare two archived NetworkManager reports, fetch each with `ds-pg-store get-format-lineage` and feed the earlier report, the later report and the target alignment to the offline [NetworkManager comparison](catalog.md#compare-networkmanager-declarations-across-captures).

For pip, export the archived version 16 report and replay with `from-format-lineage-source pip-tls-coverage`. The report retains the original sample positions for the CA bundle and client certificate settings without transferring the configured paths or file contents.

For Java, export the archived version 18 report and replay with `from-format-lineage-source java-tls-coverage`. For Gradle, export the version 26 report and replay with `from-format-lineage-source gradle-coverage`. Both preserve file roles, the producer's scan ordinals and the sanitized format observation for each selected target.

For Cargo, export the archived version 28 report and replay with `from-format-lineage-source cargo-registry-coverage`. The source envelope carries only the typed scan, source ordinals, fixed labels and registry match counts. [Cargo registry references](catalog.md#link-cargo-manifest-registries-to-selected-credential-files)

For Apache, export the archived version 30 report and replay with `from-format-lineage-source apache-auth-coverage`. The source envelope preserves the declaration positions, section kinds, reference states and source ordinals. [Apache verifier file references](catalog.md#link-apache-authuserfile-declarations-to-selected-verifier-files)

For PostgreSQL TLS configurations, the same source envelope accepts the version 32 report. Replay it with `from-format-lineage-source postgres-tls-coverage` to see the file roles and original ordinals. The broker reads the archived projection. [PostgreSQL TLS file references](catalog.md#link-postgresql-tls-settings-to-selected-files)

For libpq service configurations, bind the version 34 report and replay it with `from-format-lineage-source postgres-service-coverage`. The report retains the original scan positions, fixed file roles and the redacted password-row selection. [Libpq service lineage](catalog.md#trace-libpq-service-password-and-tls-files)

For Compose, bind the version 50 report and replay it with `from-format-lineage-source compose-coverage`. The report retains the configuration file positions and resolution counts alongside the original scan ordinals and other Compose roles. [Compose file references](catalog.md#link-compose-declarations-to-recorded-file-versions)

For file-backed Google external accounts, bind the version 38 report and replay it with `from-format-lineage-source google-external-account-coverage`. The export retains the configuration and selected token-file positions, the declared token format and the resolution state. [Google external account file references](file-profiles.md#follow-a-google-external-accounts-declared-token-file)

For GnuPG, export the archived version 24 report and replay with `from-format-lineage-source gnupg-coverage`. The report retains the original occurrence positions, keyring and trust database roles and the reported keyring flags. [GnuPG file references](catalog.md#link-gnupg-keyring-and-trust-database-declarations-to-selected-files)

### Review an Apache TLS server certificate from bound reports

Bind the recorded Apache configuration with `put-format-lineage-source` and the verified server path with `put-x509-source`. Both bindings must point to the same destination scan. Select the Apache certificate declaration by its one-based position in the recorded configuration report.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":502,"declaration":1}' |
  ds-pg-store review-apache-tls-certificate "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-apache-tls-certificate-review
```

The broker verifies the request before connecting and reads both reports under the existing TLS configuration review scope. It returns a portable review only when the verified leaf is the first certificate of the selected file occurrence. Use the [offline Apache replay](pki.md#trace-a-verified-apache-server-certificate) to query the graph.

### Compare Apache server certificates from bound reports

Bind each Apache configuration and server proof to its own destination scan and store the recorded X.509 comparison with `put-x509-comparison`. Supply the numeric report IDs as strings and the one-based declaration positions as numbers.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"520","earlier":{"configuration":"501","proof":"511","declaration":1},"later":{"configuration":"502","proof":"512","declaration":2}}' |
  ds-pg-store compare-apache-tls-certificates "$socket_dir" "$port" "$database" |
  dumbest-security from-apache-tls-certificate-comparison
```

The broker reuses the source archive relations and reads the comparison and both bindings in one transaction. Each configuration and proof must belong to the same destination scan for that endpoint. The typed snapshot follows the same [offline comparison rules](pki.md#compare-verified-apache-server-certificates-across-captures).

#### Archive an Apache server certificate comparison

Apply `0050_apache_tls_certificate_comparison.sql` as owner after the migrations for the bound reports and the X.509 comparison. It adds a dedicated relation with SELECT and INSERT granted to the broker role. Use the same numeric report IDs and declaration positions as in the direct comparison request.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"520","earlier":{"configuration":"501","proof":"511","declaration":1},"later":{"configuration":"502","proof":"512","declaration":2}}' |
  ds-pg-store put-apache-tls-certificate-comparison "$socket_dir" "$port" "$database" 521
ds-pg-store get-apache-tls-certificate-comparison "$socket_dir" "$port" "$database" 521 |
  dumbest-security from-apache-tls-certificate-comparison
```

The archive retains the resolved destination scan IDs. Reading reconstructs the comparison from both configuration and proof pairs in one repeatable-read transaction. Rebinding the same portable scan to a different destination ID causes the archived read to fail. The broker accepts identical retries and refuses a different request for the same archive ID. The portable result can also be replayed by the same reader as the [encrypted local archive](pki.md#archive-and-reopen-an-apache-server-certificate-comparison).

### Archive a certificate request comparison

Apply `0051_x509_request_comparison.sql` as owner after `0004_scan.sql` in the dedicated synthetic database. Export the exact scan that produced the [local encrypted archive](pki.md#archive-and-reopen-a-certificate-request-comparison). Here `71` is the destination scan and `80` is the destination archive.

```sh
set -o pipefail
dumbest-security snapshot "$catalog_dir" "$key_dir" domain.synthetic request-scan |
  ds-pg-store put-scan "$socket_dir" "$port" "$database" 71
dumbest-security export-x509-request-comparison-source "$catalog_dir" "$key_dir" domain.synthetic request-review 71 |
  ds-pg-store put-x509-request-comparison "$socket_dir" "$port" "$database" 80
ds-pg-store get-x509-request-comparison "$socket_dir" "$port" "$database" 80 |
  dumbest-security from-x509-request-comparison report
```

The archive holds the redacted projection and comparison, including the producer's capture summary and both original role positions. The broker checks every scan field and the profile order against the imported scan. On read it checks the foreign key and both role positions before returning the version 2 comparison. Identical retries succeed. Changing the report or its scan binding requires a new archive ID. The original file checks happen in the local catalog. File paths, certificate and CSR bytes, and keys stay outside the transfer.

### Review a PostgreSQL TLS server certificate from bound reports

Bind a recorded configuration report with `put-format-lineage-source` and a verified server path with `put-x509-source`. Both reports must address the same destination scan ID. This query uses the existing format and certificate source tables in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":601}' |
  ds-pg-store review-postgres-tls-certificates "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-postgres-tls-certificate-review
```

The request names the configuration report as the final broker argument and the certificate report in the bounded JSON input. The broker validates both scan bindings and the declared leaf position before returning the portable review on an anonymous pipe. The reports carry redacted certificate metadata, role labels and source positions. [Offline certificate lineage](pki.md#trace-the-verified-server-certificate-of-a-postgresql-configuration).

The same request can join a bound version 34 libpq service report with a bound client URI verification or revocation proof. The version 2 review retains every matching profile position and its exact client certificate file occurrence. Replay it with the same offline reader. [Libpq client certificate lineage](pki.md#trace-the-client-certificate-of-a-libpq-service)

### Compare libpq client certificates from bound reports

Bind each service report and client proof to its own archived scan and store the recorded X.509 comparison with `put-x509-comparison`. Supply `get-x509-comparison`, the two `review-postgres-tls-certificates` results in capture order, and the explicit profile alignment to the [sealed comparison command](pki.md#compare-libpq-client-certificates-across-captures). The broker returns the existing redacted records, and the local reader performs the join and checks the scope.

To archive the comparison in the broker's database, apply `0049_postgres_client_certificate_comparison.sql` as owner after the migrations for the bound reviews and the X.509 comparison. Use canonical positive numeric IDs written as strings in the request.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"190","earlier":{"configuration":"150","proof":"170"},"later":{"configuration":"151","proof":"171"},"workloads":[{"earlier":1,"later":2}]}' |
  ds-pg-store put-postgres-client-certificate-comparison "$socket_dir" "$port" "$database" 220
ds-pg-store get-postgres-client-certificate-comparison "$socket_dir" "$port" "$database" 220 |
  dumbest-security from-postgres-client-certificate-comparison
```

The broker stores the selected report IDs, resolved scan IDs and portable comparison in a dedicated relation with SELECT and INSERT grants. On read it reconstructs the comparison from the current source rows in one repeatable-read transaction. Rebinding the same portable evidence to a different database scan ID causes the read to fail. The returned comparison has the same format as the [encrypted local archive](pki.md#archive-and-reopen-a-libpq-client-certificate-comparison).

### Review workloads for bound Git credential reports

Bind a version 46 Git credential report to its [exact portable scan](#bind-recorded-format-lineage-to-a-scan). Attach [workload declarations](#replay-capture-lineage-at-an-attachment-cutoff) to that destination scan. The broker reads the source binding and the selected declaration receipt in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-git-credential-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-git-credential-workload-review report
```

Use the receipt cutoff from the destination catalog. The portable review keeps the producer's scan ordinals and helper positions. The offline readers evaluate impact from this projection. [SQLCipher review and date semantics](catalog.md#trace-declared-workloads-through-git-credential-helpers)

### Review workloads for bound Compose reports

Bind the recorded Compose report to its [exact portable scan](#bind-recorded-format-lineage-to-a-scan) and attach the [workload declaration receipt](#replay-capture-lineage-at-an-attachment-cutoff) to that destination scan. Use the receipt sequence from the receiving catalog. The broker reads the saved binding and the selected declaration receipt in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-compose-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-compose-workload-review impact sample.01
```

The CLI and desktop use the same portable review as SQLCipher. The review retains the manifest and file ordinals, each service's static roles and the original coverage. [SQLCipher review and date semantics](catalog.md#review-declared-compose-consumers)

### Review workloads for bound NetworkManager reports

Bind a version 54 NetworkManager report to its [exact portable scan](#bind-recorded-format-lineage-to-a-scan) and attach the [workload declarations](#replay-capture-lineage-at-an-attachment-cutoff) to that destination scan. Use the receipt sequence assigned by the receiving catalog. The broker reads the verified binding and the visible receipt in one repeatable-read transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-networkmanager-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-networkmanager-workload-review impact sample.01
```

The CLI and desktop use the same portable review as SQLCipher. The result carries selected scan ordinals, static roles and declared consumers at the requested time and receipt cutoff. [SQLCipher review and date semantics](catalog.md#review-declared-networkmanager-consumers)

### Review workloads for bound OpenVPN reports

Bind a version 52 OpenVPN report to its [exact portable scan](#bind-recorded-format-lineage-to-a-scan). Attach [workload declarations](#replay-capture-lineage-at-an-attachment-cutoff) to that destination scan and use the receipt sequence from the receiving catalog. The isolated broker reads the source binding and selected receipt in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-openvpn-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-openvpn-workload-review impact sample.02
```

The CLI and desktop use the same portable review as SQLCipher. The review retains each declaration's file role, connection profile and original scan position. It evaluates direct workload references and the configuration's declared dependencies at the selected effective date and knowledge cutoff. [SQLCipher review and date semantics](catalog.md#review-declared-openvpn-consumers)

### Review workloads for bound Ansible Vault reports

Bind a version 48 Ansible Vault report to its [exact portable scan](#bind-recorded-format-lineage-to-a-scan) and attach the [workload declaration receipt](#replay-capture-lineage-at-an-attachment-cutoff) to that destination scan. Use the reference cutoff of the receiving catalog.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-ansible-vault-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-ansible-vault-workload-review report
```

The broker uses the same portable version 12 review as SQLCipher. The CLI and desktop use the recorded positions, declaration dates and file roles to evaluate the possible impact of a password-source change. The review distinguishes a standalone Vault envelope from a YAML document containing matching Vault values. [SQLCipher workload review](catalog.md#trace-declared-workloads-through-ansible-vault-settings)

### Review workloads for bound Apache authentication reports

Bind a version 30 report to its exact portable scan and attach the [workload declaration receipt](#replay-capture-lineage-at-an-attachment-cutoff) to that scan ID. The broker reads the bound scan, report and visible declaration batch in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-apache-auth-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-apache-auth-workload-review report
```

Use the receipt cutoff from the destination catalog. The resulting review retains the source positions and section kinds, and the offline readers can replay it without the database. The same typed request works over the checked private TLS transport. [SQLCipher review and date semantics](catalog.md#review-declared-consumers-of-recorded-apache-authentication-files)

### Review workloads for bound Google external account reports

Bind the version 38 report to its exact portable scan and attach the declarations to that scan with [`put-lineage-with-receipt`](#replay-capture-lineage-at-an-attachment-cutoff). The broker reads the bound scan, report and declaration receipt in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-google-external-account-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-google-external-account-workload-review report
```

Use the destination catalog's receipt cutoff. The portable review includes the exact file positions, static roles and declaration dates. The CLI and desktop can reopen it offline. [SQLCipher review and date semantics](catalog.md#review-declared-consumers-of-a-google-external-account)

Two exports can feed the offline comparison, including a pair drawn from different catalogs. Capture completion times determine the input order. Each review supplies its own receipt cutoff and the caller supplies the workload alignment. [Comparison workflow](catalog.md#review-declared-consumers-of-a-google-external-account)

The broker can also compare two bound reports directly in one repeatable-read transaction. Send the same comparison request with the two numeric bound report IDs as strings. The broker returns the portable comparison on anonymous stdout.

```sh
cat "$comparison_request" |
  ds-pg-store compare-google-external-account-workloads "$socket_dir" "$port" "$database" |
  dumbest-security from-google-external-account-workload-comparison report
```

### Review workloads for bound systemd reports

Bind a [recorded systemd report](#bind-recorded-format-lineage-to-a-scan) to its exact portable scan and attach the declaration batch to that scan with [`put-lineage-with-receipt`](#replay-capture-lineage-at-an-attachment-cutoff). Use the numeric bound report ID and the receipt cutoff from the destination catalog.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-systemd-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-systemd-workload-review impact sample.01
```

The broker reads the saved scan binding and the visible declaration batch in one transaction. The review carries the unit and target ordinals, file roles, dates and receipt cutoff. The offline readers derive impact from the portable review without reopening the original files. [SQLCipher review](catalog.md#trace-workloads-through-recorded-systemd-unit-fragments)

### Review verified certificates for bound systemd reports

Bind a systemd lineage report with `put-format-lineage-source` and a recorded certificate proof with `put-x509-source` against the same numeric scan ID. Attach a workload declaration batch to that scan. The broker reads both bound reports and the visible declaration receipt in one repeatable-read transaction via the existing checked storage transport.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"610","references_through":1}' |
  ds-pg-store review-systemd-certificates "$socket_dir" "$port" "$database" 510 |
  dumbest-security from-systemd-certificate-review impact version.0
```

Use the destination catalog's receipt cutoff. The report retains the original producer capture and exact certificate file positions. [SQLCipher review and date semantics](pki.md#trace-verified-certificates-through-recorded-systemd-units)

### Review workloads for bound NGINX proxy TLS reports

Bind the recorded NGINX report using `put-format-lineage-source`. Store the workload declarations for its destination scan using `put-lineage-with-receipt`. The broker reads the bound report and receipt in one repeatable-read transaction.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-nginx-proxy-tls-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-nginx-proxy-tls-workload-review report
~~~

Use the destination receipt sequence for the cutoff. The report retains the original occurrence and block positions. The [local reader and desktop](catalog.md#review-declared-consumers-of-nginx-proxy-tls-files) accept the same snapshot.

### Review verified certificates for bound NGINX reports

Bind a version 44 NGINX TLS declaration report with `put-format-lineage-source` and a recorded server or proxy client certificate proof with `put-x509-source` to the same destination scan. Attach a workload declaration batch to that scan using `put-lineage` and use the destination receipt cutoff. A TLS client URI proof selects proxy certificate declarations and their associated key-file roles.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"610","references_through":1}' |
  ds-pg-store review-nginx-tls-certificates "$socket_dir" "$port" "$database" 510 |
  dumbest-security from-nginx-tls-certificate-review report
```

The broker validates the typed request before connecting and reads the bound sources and workload receipt in one transaction. The offline readers use the original block and file positions. [SQLCipher review and date semantics](pki.md#trace-verified-certificates-through-recorded-nginx-blocks)

### Review trust bundles for bound NGINX reports

Import the recorded NGINX configuration with `put-format-lineage-source` and the certificate inventory page with `put-x509-source`. Bind both reports to the same numeric scan ID. Attach the workload declarations to that scan with `put-lineage-with-receipt`.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"610","references_through":1}' |
  ds-pg-store review-nginx-trust-bundle "$socket_dir" "$port" "$database" 510 |
  dumbest-security from-nginx-trust-bundle-review report
```

The broker uses the same restricted read scope as the other TLS file reviews. The reply retains the producer's bundle positions and the destination receipt cutoff. [Local review and date semantics](pki.md#trace-certificates-in-nginx-trust-bundles)

### Trace CRL checks for bound NGINX reports

Import the NGINX configuration with `put-format-lineage-source` and the recorded policy 6 proof with `put-x509-source`. Bind both to the same archived scan. Use the existing [NGINX certificate workload migrations](#review-verified-certificates-for-bound-nginx-reports).

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"602","references_through":1}' |
  ds-pg-store review-nginx-crls "$socket_dir" "$port" "$database" 601 |
  dumbest-security from-nginx-crl-review report
~~~

The broker validates the scan binding and reads the requested reference receipt in one transaction. The review links the checked CRL to the exact selected occurrence for the incoming client or upstream server directive. The [offline reader and desktop](pki.md#trace-the-checked-crl-to-an-nginx-declaration) use the same snapshot as SQLCipher.

### Trace CRL checks for bound Apache reports

Bind the recorded Apache configuration with `put-format-lineage-source` and the policy 6 proof with `put-x509-source` to the same archived scan. Apply migrations `0003`, `0004`, `0005`, `0006`, `0010`, `0017`, `0018`, `0021`, `0026` and `0032` in order in a disposable database. Attach workload declarations to the destination scan and use that catalog's receipt cutoff.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"602","references_through":1}' |
  ds-pg-store review-apache-crls "$socket_dir" "$port" "$database" 601 |
  dumbest-security from-apache-crl-review report
~~~

The broker uses the same restricted read scope as the other TLS file reviews. The reply retains the producer's occurrence ordinals and the destination receipt cutoff. [Local review and date semantics](pki.md#trace-the-checked-crl-to-an-apache-declaration)

### Compare verified NGINX certificates from bound reports

Use the [NGINX comparison request](pki.md#compare-verified-nginx-certificates-across-captures) with numeric destination report IDs in the `certificates`, `configuration` and `certificate_report` strings. Bind each configuration and proof to its destination scan, import the recorded certificate comparison with `put-x509-comparison`, and use the destination workload receipt cutoffs.

```sh
set -o pipefail
cat nginx-comparison-request.json |
  ds-pg-store compare-nginx-tls-certificates "$socket_dir" "$port" "$database" |
  dumbest-security from-nginx-tls-certificate-comparison
```

The broker checks the request before connecting and reads the exact bound records and workload cutoffs in one transaction. It requires the same verified usage at both endpoints. The portable comparison retains the producer positions and the caller's explicit declaration and workload alignment.

#### Archive an NGINX certificate comparison

As the owner of the dedicated database, apply `0052_nginx_tls_certificate_comparison.sql` after provisioning the NGINX comparison sources. Use the same comparison request and a positive numeric archive ID.

```sh
set -o pipefail
cat nginx-comparison-request.json |
  ds-pg-store put-nginx-tls-certificate-comparison "$socket_dir" "$port" "$database" 903
ds-pg-store get-nginx-tls-certificate-comparison "$socket_dir" "$port" "$database" 903 |
  dumbest-security from-nginx-tls-certificate-comparison
```

The broker role can insert and select archive records. The broker pins both destination scan IDs, the effective and knowledge dates, and the workload receipt cutoffs. The same request can be retried after new receipts arrive. Each read rebuilds the comparison from the bound source records in one transaction and returns the portable report.

### Review workloads for bound OpenSSH configuration

Transfer the recorded OpenSSH configuration with `put-format-lineage-source` and attach the workload receipt to its destination scan. The numeric final argument selects the configuration report. Supply the destination receipt cutoff and optional effective and knowledge dates in the same request as the local catalog.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-ssh-config-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-ssh-config-workload-review report
```

The broker reads the bound scan, format projection and visible receipt in one transaction using the existing workload scope. The report keeps the producer's original file positions. [OpenSSH workload and impact queries](ssh.md#review-declared-consumers-of-openssh-client-files)

### Review workloads for bound Cargo registry reports

Bind a version 28 report to its exact portable scan and attach the workload declaration receipt to the destination scan. The final numeric argument selects the bound report. The broker reads the matching scan, report and visible declaration batch in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-cargo-registry-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-cargo-registry-workload-review
```

Use the existing format lineage and workload receipt relations. Preserve `references_through` and both dates from the [report](catalog.md#review-declared-consumers-of-recorded-cargo-registry-files) for replay. The offline readers use the original capture and ordinals in the typed projection. The checked Unix socket and private TLS modes accept the same request.

Use two exported reviews with an explicit workload alignment to [compare Cargo registry consumers offline](catalog.md#compare-declared-cargo-registry-workloads-across-captures).

#### Archive a Cargo registry workload comparison

Apply `0046_cargo_registry_workload_comparison.sql` as the owner of the dedicated synthetic database after the format lineage source and workload receipt migrations. Bind each source report to its stored scan and export the reviews through the broker before comparing them. The archive ID and both report IDs are positive numeric IDs. The broker role can insert and select archive records.

```sh
set -o pipefail
{
  printf '%s\n' '{"schema_version":1,"earlier":"501","later":"502"}'
  cat PRIVATE_COMPARISON_JSON
} | ds-pg-store put-cargo-registry-workload-comparison "$socket_dir" "$port" "$database" 903

ds-pg-store get-cargo-registry-workload-comparison "$socket_dir" "$port" "$database" 903 |
  dumbest-security from-cargo-registry-workload-comparison report
ds-pg-store list-cargo-registry-workload-comparisons "$socket_dir" "$port" "$database"
```

The archive holds foreign keys to both lineage source bindings. The broker checks the restricted role and reconstructs the two reviews at their recorded cutoffs in one transaction on writes and on reopening. The list returns stored summaries in archive ID order and accepts the exclusive cursor `next_after`. If a concurrent insert fails serialization, repeat the same request to compare it with the committed archive.

### Review workloads for bound npm reports

For the same scan ID used by `put-format-lineage-source`, [store the workload declarations](#declared-workload-references) and attach the receipt with `attach-workload-references`. The review uses the existing scan binding and reads one visible declaration batch.

~~~sh
set -o pipefail
ds-pg-store attach-workload-references "$socket_dir" "$port" "$database" 71
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-npm-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-npm-workload-review report
~~~

The report ID selects the bound scan. The receipt number belongs to the destination catalog. The original scan sequence and selected occurrence positions remain producer-scoped. The broker supports the same bounded request and portable review as the [local catalog](catalog.md#review-declared-consumers-of-recorded-npm-files).

### Review workloads for bound kubeconfig reports

Import the recorded version 12 report against its exact scan as described in [Bind recorded format lineage to a scan](#bind-recorded-format-lineage-to-a-scan). For that destination scan ID, store the synthetic workload declarations and attach their receipt. The review reads the binding and the visible declaration batch in one transaction.

~~~sh
set -o pipefail
ds-pg-store attach-workload-references "$socket_dir" "$port" "$database" 71
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-kubeconfig-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-kubeconfig-workload-review report
~~~

The report preserves the source capture, file positions and context roles. The declaration receipt and journal cutoff belong to the destination catalog. The same portable review opens in the offline CLI and desktop. [SQLCipher review](catalog.md#review-declared-consumers-of-recorded-kubeconfig-files)

### Review workloads for bound Maven reports

Import the recorded version 14 report against its exact scan as described in [Bind recorded format lineage to a scan](#bind-recorded-format-lineage-to-a-scan). Reopen the binding with `get-format-lineage-source` piped to `from-format-lineage-source maven-coverage` to inspect its original sample ordinals. Attach the declarations for that destination scan before requesting the review.

~~~sh
set -o pipefail
ds-pg-store attach-workload-references "$socket_dir" "$port" "$database" 71
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-maven-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-maven-workload-review report
~~~

Both the Unix-socket and isolated private TLS broker support the same bounded request. The source capture and key settings keep their producer positions. Reference receipts and journal cutoffs belong to the destination catalog. [SQLCipher Maven review](catalog.md#review-declared-consumers-of-recorded-maven-files)

### Review workloads for bound pip TLS reports

Bind the recorded version 16 pip TLS report to its exact portable scan. Store and attach declarations for that destination scan. Then query the bound report with the broker over the Unix socket or the isolated private TLS connection. [Source binding](#bind-recorded-format-lineage-to-a-scan)

~~~sh
set -o pipefail
ds-pg-store attach-workload-references "$socket_dir" "$port" "$database" 71
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-pip-tls-workloads "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-pip-tls-workload-review report
~~~

The broker validates the bounded query before connecting and reads the binding and one visible declaration receipt in a read-only transaction. Section and file positions come from the original capture. The receipt and journal cutoff belong to the destination catalog. [SQLCipher pip TLS review](catalog.md#review-declared-consumers-of-recorded-pip-tls-files)

For a comparison, use two bound reports with explicit dates and cutoffs as the inputs to the sealed CLI. The comparison derives its results offline from the two returned reviews and the supplied workload alignment. [Compare declared pip TLS workloads](catalog.md#compare-declared-pip-tls-workloads-across-captures)

### Review workloads for bound AWS profile reports

Import the version 22 AWS profile lineage report against its exact scan using the [recorded format lineage transfer](#bind-recorded-format-lineage-to-a-scan). Attach the declaration receipt to the destination scan. The broker reads the bound report, scan and chosen receipt within the checked storage transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-aws-profile-workloads /ABS/SOCKET_DIR 55436 postgres 507 |
  dumbest-security from-aws-profile-workload-review report
```

The input accepts the same effective date, knowledge date and optional receipt cutoff as SQLCipher. The portable reply uses producer-scoped occurrence positions and a destination-scoped receipt number. Its workload references apply to files. [SQLCipher review](catalog.md#review-declared-consumers-of-recorded-aws-profile-files)

### Review workloads for bound Gradle reports

Import the version 26 report with its exact [source scan](#bind-recorded-format-lineage-to-a-scan). Attach [workload declarations](#replay-capture-lineage-at-an-attachment-cutoff) to the numeric destination scan. The broker reads the bound report and that scan's declaration receipt in one transaction.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-gradle-workloads /ABS/SOCKET_DIR 55436 postgres 91 |
  dumbest-security from-gradle-workload-review
```

The request uses the same dates and optional `references_through` selector as [SQLCipher](catalog.md#review-declared-consumers-of-recorded-gradle-files). The broker returns the producer's occurrence ordinals and the destination catalog's receipt cutoff. Use that returned cutoff for another read of the same PostgreSQL catalog, or reopen the projection directly with the offline CLI or desktop.

### Archive Gradle workload comparisons

Apply `0045_gradle_workload_comparison.sql` as owner after `0003_coverage.sql` in the dedicated synthetic database. The broker role receives SELECT and INSERT on the dedicated archive. Submit a portable comparison under a positive numeric archive ID.

```sh
set -o pipefail
cat comparison.json |
  ds-pg-store put-gradle-workload-comparison "$socket_dir" "$port" "$database" 901
ds-pg-store list-gradle-workload-comparisons "$socket_dir" "$port" "$database"
ds-pg-store get-gradle-workload-comparison "$socket_dir" "$port" "$database" 901 |
  dumbest-security from-gradle-workload-comparison report
```

An identical retry succeeds. The broker refuses different evidence under the same archive ID. The list returns up to 16 validated summaries in numeric order and checks the first row beyond the page before returning `next_after`. The same operations use the existing private TLS transport. Replay retains the producer's capture IDs, dates, receipt cutoffs and alignment. [SQLCipher archive](catalog.md#store-gradle-workload-comparisons)

For an archive of reviews originally exported by this PostgreSQL catalog, pass the ordered format report IDs to verify the two source bindings. The broker reconstructs both reviews in one repeatable-read transaction using the archived dates and receipt cutoffs. The request uses positive numeric report IDs encoded as JSON strings.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier":"508","later":"509"}' |
  ds-pg-store replay-gradle-workload-comparison "$socket_dir" "$port" "$database" 901 |
  dumbest-security from-gradle-workload-comparison report
```

### Store pip TLS workload comparisons

Apply `0036_pip_tls_workload_comparison.sql` after `0003_coverage.sql` in the dedicated synthetic database. The broker role receives SELECT and INSERT on the dedicated comparison collection. The broker validates both reviews and the workload alignment before storing the bounded pair under a positive numeric run ID. It revalidates the archived pair on read.

~~~sh
set -o pipefail
cat SYNTHETIC-COMPARISON.json |
  ds-pg-store put-pip-tls-workload-comparison "$socket_dir" "$port" "$database" 901
ds-pg-store list-pip-tls-workload-comparisons "$socket_dir" "$port" "$database"
ds-pg-store get-pip-tls-workload-comparison "$socket_dir" "$port" "$database" 901 |
  dumbest-security from-pip-tls-workload-comparison report
~~~

An identical retry succeeds. A write with different evidence for the same run ID is refused. List pages contain up to 16 summaries in numerical order. Pass the returned `next_after` as the final argument to continue. The checked private TLS broker accepts the same framed operations. Replay retains the original reviews, dates, cutoffs and alignment in the offline CLI or desktop. [SQLCipher archive](catalog.md#store-pip-tls-workload-comparisons)

### Store NetworkManager reference comparisons

Apply `0055_networkmanager_comparison.sql` as owner after `0003_coverage.sql` in the dedicated synthetic database. The broker role receives SELECT and INSERT on the dedicated collection. The archive stores both typed reports and the reviewed target alignment.

~~~sh
set -o pipefail
cat ./networkmanager-comparison.json |
  ds-pg-store put-networkmanager-lineage-comparison "$socket_dir" "$port" "$database" 501
ds-pg-store list-networkmanager-lineage-comparisons "$socket_dir" "$port" "$database"
ds-pg-store get-networkmanager-lineage-comparison "$socket_dir" "$port" "$database" 501 |
  dumbest-security from-networkmanager-lineage-comparison changes
~~~

The broker validates the submitted snapshot before opening the database session. An identical retry succeeds, and an incompatible snapshot under the same numeric run ID is refused. List pages contain up to 16 summaries in numeric order. Use the returned `next_after` as the final argument to continue. Replay preserves the producer's original capture positions. [SQLCipher archive](catalog.md#archive-a-networkmanager-comparison)

## Synthetic Compose reference comparisons

Apply `0023_compose_comparison.sql` after `0003_coverage.sql` in the dedicated synthetic database. The broker role receives SELECT and INSERT on the dedicated comparison collection. The stored pair contains both redacted Compose captures and their numeric alignment.

Pipe a paired export to `ds-pg-store put-compose-lineage-comparison SOCKET_DIR PORT DATABASE RUN`. Reopen it with `get-compose-lineage-comparison` piped into the offline CLI or desktop. The same operations work through the isolated private TLS broker. `list-compose-lineage-comparisons SOCKET_DIR PORT DATABASE [AFTER_RUN]` returns up to 16 summaries and validates the stored bytes. Repeating an identical write succeeds. Reusing the run ID for different evidence is refused. [Compose comparison commands](catalog.md#save-and-reopen-a-compose-reference-comparison)

For [recorded Compose lineage](catalog.md#link-compose-declarations-to-recorded-file-versions), stage each scan and its `put-format-lineage-source` attachment before producing the comparison. The transfer retains the producer's scan sequence and selected ordinals even when the scans use different numeric IDs in PostgreSQL. Read the bound source independently with `get-format-lineage-source`. Feed the two `get-format-lineage` results and the reviewed alignment to the offline comparator. The version 2 pair carries both producer captures and their original sample positions.

## Synthetic systemd reference comparisons

Apply `0022_systemd_comparison.sql` after `0003_coverage.sql` in the dedicated synthetic database. The migration grants the broker role SELECT and INSERT on a separate comparison table. Both captures and the caller's numeric alignment are included in each version 1 comparison, under a positive numeric run ID.

Pipe a paired export to `ds-pg-store put-systemd-lineage-comparison SOCKET_DIR PORT DATABASE RUN`. Reopen it with `get-systemd-lineage-comparison` piped into the offline CLI or desktop. The same operations work through the isolated private TLS broker. `list-systemd-lineage-comparisons SOCKET_DIR PORT DATABASE [AFTER_RUN]` returns up to 16 summaries and revalidates the stored bytes. Repeating an identical write succeeds. A write with different evidence for the same run is refused. [Encrypted catalog commands](catalog.md#save-and-reopen-a-systemd-reference-comparison)

The offline reader derives the evidence comparison for aligned, referenced files from the original reports returned by the broker. The broker stores one paired record under the existing schema. [Target observations](catalog.md#compare-systemd-references-across-two-captures)

For [recorded systemd lineage](catalog.md#link-systemd-declarations-to-recorded-file-versions), stage each scan and its `put-format-lineage-source` attachment. The offline comparator accepts the two recorded format-lineage reports and the reviewed alignment. Its version 2 pair retains the original unit and target ordinals, even when PostgreSQL assigns different numeric run IDs to those scans.

## Synthetic format comparisons

Apply migration `0015_format_comparison.sql` after `0003_coverage.sql` in the disposable database. Use `put-format-comparison`, `get-format-comparison` and `list-format-comparisons` with the same socket, port and database arguments as the format reports. Writes take one [comparison snapshot](file-profiles.md#compare-two-synthetic-captures) of up to 1 KiB on anonymous stdin. Reads require anonymous stdout. The role has SELECT and INSERT on the dedicated table. The comparison reader and desktop reopen the same projection as the [encrypted catalog](catalog.md#store-synthetic-format-comparisons).

An identical retry succeeds and a different snapshot for the same run is refused. The summary page uses numerical run order, with up to 100 records and an exclusive `next_after` cursor. The broker revalidates the stored bytes on read and while listing, including the lookahead row. The same operations work with the isolated private TCP adapter.

Version 2 [pairs with different detector rules](file-profiles.md#open-captures-from-different-detector-rules) use the same table and include both rule versions in the summary. Readers validate each capture against its own rule version before displaying the recorded observations.

## Synthetic identity journal

Apply migration `0017_identity_journal.sql` after `0004_scan.sql` in a dedicated synthetic database. Store a scan with `put-scan` before declaring its identity. The declaration uses the stored numeric run and the zero-based profile position from that scan. The broker validates the scan and coverage together, then checks the position before appending.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"event":101,"prior":null,"run":36,"ordinal":0,"asset":7,"version":1,"effective_ns":1700000003000000000}' |
  ds-pg-store put-identity-event /ABS/SOCKET_DIR 55436 postgres
printf '%s\n' '{"schema_version":1,"asset":7,"effective_ns":1700000005000000000,"through":1}' |
  ds-pg-store identity-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-identity-snapshot impact asset.7
```

Give each declaration a positive unique event ID. The first declaration uses a null prior. A correction or withdrawal identifies the latest appended event for the same run and occurrence. Withdraw by setting both asset and version to zero. An identical retry returns the original sequence. Writers assign sequences under one transaction lock so that a returned cutoff identifies a committed prefix. Replay selects the highest sequence within that prefix whose declaration is effective by the requested instant.

`identity-snapshot` accepts a version 1 query with an asset and an effective instant in UTC nanoseconds. Omit `through` to take the latest visible sequence. Reuse the returned `context.through` and set `after` to `context.next_after` to continue a page at the same effective time. Pages carry at most 100 memberships. The occurrence IDs use the capture's caller-assigned PostgreSQL run. A separate version 1 query compares two effective dates.

```sh
printf '%s\n' '{"schema_version":1,"asset":7,"earlier_ns":1700000002000000000,"later_ns":1700000005000000000,"through":1}' |
  ds-pg-store identity-comparison-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security-desktop --identity-comparison-snapshot
```

Both dates use one identity cutoff. SQL selects the latest effective decision per occurrence before considering the asset. The viewer reconstructs the existing version 1 graph from the returned pages.

### Inspect the decision history of an occurrence

`identity-at` resolves one stored run and zero-based ordinal. It returns the source coverage, the effective instant and the journal cutoff. A withdrawal has an event receipt whose asset and version are zero. A null declaration means that no event was effective within the requested cutoff.

```sh
printf '%s\n' '{"schema_version":1,"run":36,"ordinal":0,"effective_ns":1700000005000000000,"through":1}' |
  ds-pg-store identity-at /ABS/SOCKET_DIR 55436 postgres | jq .
printf '%s\n' '{"schema_version":1,"run":36,"ordinal":0,"through":1,"after":0}' |
  ds-pg-store identity-events /ABS/SOCKET_DIR 55436 postgres | jq .
```

`identity-events` lists the occurrence's declarations in append order, including scheduled decisions and withdrawals. It returns up to 100 events with both their recording and effective times. Omit `through` to take the latest sequence. For subsequent pages, keep the same `through` and use `next_after` as `after`. The response identifies the last event at or before that cursor as `previous_event` and the broker checks the predecessor chain through the lookahead before returning the page. Both queries use anonymous pipes for the request and response. They use the existing journal migration over Unix sockets and private TLS.

To open the decision and history together in the offline explorer, export both with `identity-occurrence-snapshot`. This uses the same journal grants and pins both results to one cutoff. The desktop displays the supplied numeric run as the capture number. The same export can be piped to `dumbest-security from-identity-occurrence-snapshot`.

```sh
printf '%s\n' '{"schema_version":1,"run":36,"ordinal":0,"effective_ns":1700000005000000000,"through":1,"after":0}' |
  ds-pg-store identity-occurrence-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security-desktop --identity-occurrence-snapshot
```

Use `identity-occurrence-comparison` to resolve the same occurrence at two effective instants. It uses the existing journal grants over Unix sockets and private TLS. The broker pins both decisions and the history page to the same journal sequence.

```sh
printf '%s\n' '{"schema_version":1,"run":36,"ordinal":0,"earlier_ns":1700000003000000000,"later_ns":1700000007000000000,"through":3,"after":0}' |
  ds-pg-store identity-occurrence-comparison /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security-desktop --identity-occurrence-comparison
```

Pipe the export to `dumbest-security from-identity-occurrence-comparison` to read the outcome and both receipts as JSON. When requesting another page, use `history.next_after` as `after` and retain both effective instants and the returned cutoff.

### Review the declaration history of an asset

`identity-asset-history` uses the existing synthetic scan and identity journal migrations. It reads a page of declarations that either name the selected asset or supersede a declaration naming it. The output pairs each declaration with its immediate predecessor, preserving the recording and effective times and the coverage of the original capture.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"asset":7}' |
  ds-pg-store identity-asset-history "$socket_dir" "$port" "$database" |
  dumbest-security from-identity-asset-history
~~~

The broker validates the referenced positions and returns up to 32 rows in journal sequence order. Each run number identifies the original stored scan. For another page, set `after` to the returned `next_after` and keep the original `through`. The request and response use anonymous pipes. The same operation works through the isolated private TLS broker and the response opens in `dumbest-security-desktop --identity-asset-history`. [SQLCipher query](catalog.md#review-the-declaration-history-of-an-asset)

### Browse the identity declaration journal

`identity-journal` reads declarations across all stored scans in the synthetic journal, using the existing scan and identity migrations. It pins the watermark and reads the requested sequence range and source coverage in one transaction. Each page contains up to 32 declarations with their immediate predecessors. Numeric run IDs identify the stored PostgreSQL scans.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store identity-journal "$socket_dir" "$port" "$database" |
  dumbest-security from-identity-journal
~~~

Continue with the original `through` and set `after` to `next_after`. The broker checks the first row beyond the page before returning a continuation. A missing sequence, invalid predecessor or invalid source position causes refusal. The response opens in `dumbest-security-desktop --identity-journal` using the same reader as [SQLCipher](catalog.md#browse-the-identity-declaration-journal).

### Replay effective changes to an asset across captures

`identity-asset-timeline` reads the existing synthetic identity journal. Give `start_ns` and `end_ns` as UTC nanoseconds since the Unix epoch. The broker pins the journal cutoff, resolves tied dates and backdated decisions, and validates both receipts and their source positions.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"asset":7,"start_ns":1700000003000000000,"end_ns":1700000007000000000}' |
  ds-pg-store identity-asset-timeline "$socket_dir" "$port" "$database" |
  dumbest-security from-identity-asset-timeline
~~~

The effective state at the start is the baseline. Up to 32 changes after that time appear in effective-time and journal-sequence order. Set `after` to the returned `next_after` object together with the original `through` and dates to continue. The typed page also feeds `dumbest-security-desktop --identity-asset-timeline`. The checked Unix socket and private TLS transports use the same request and response. [SQLCipher query and effective-time rules](catalog.md#replay-effective-changes-to-an-asset-across-captures)

### Compare declarations across two stored captures

```sh
printf '%s\n' '{"schema_version":1,"first_run":36,"second_run":37,"effective_ns":1700000005000000000}' |
  ds-pg-store compare-identities /ABS/SOCKET_DIR 55436 postgres | jq .
```

The broker uses one effective instant and one identity journal cutoff for two distinct stored scans. It selects the latest effective decision per occurrence, including corrections and withdrawals, before grouping the remaining assignments by asset. Each side reports its coverage, full declared membership count and up to eight occurrence examples per asset. When each capture contributes exactly one occurrence for an asset, the pair reports whether their declared versions agree. The PostgreSQL page reports `same_recorded_location` as null because its occurrence positions are local to each capture.

The response uses the same page shape as [SQLCipher `compare-identities`](catalog.md#resolve-and-compare-declarations). It returns up to 100 asset groups. Continue with `page.next_after` as `after` and the original `page.through` as `through`. The two run IDs keep the order supplied in the request. This read uses the existing identity journal grants over the checked Unix socket and private TLS.

To inspect the response locally, replace `jq .` in the example with `dumbest-security-desktop --capture-comparison` or `dumbest-security from-capture-comparison`. Both use the [same bounded page reader](catalog.md#open-a-capture-comparison-in-the-desktop-explorer) as the SQLCipher workflow.

### Include workload references in the identity journal

Apply `0018_workload_receipts.sql` after `0005_lineage.sql` and `0017_identity_journal.sql`. Use `put-lineage-with-receipt` to store and attach a typed workload declaration in one transaction. If the declaration is already staged, use `attach-workload-references`. The broker validates the declaration against the saved scan before assigning a sequence. An identical attachment returns the existing sequence.

```sh
ds-pg-store attach-workload-references /ABS/SOCKET_DIR 55436 postgres 36
printf '%s\n' '{"schema_version":1,"asset":7,"effective_ns":1700000005000000000,"through":1,"references_through":1}' |
  ds-pg-store identity-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-identity-snapshot impact asset.7
```

Set `with_references` to true to use the latest attachment sequence. Use `references_through` to replay an earlier attachment cutoff, including zero to replay a view before any attachments. Record both returned cutoffs when paging. A comparison uses both cutoffs at each date. It includes a declaration only within its effective interval and for selected membership of its exact scan and occurrence. Views with references return up to 32 memberships per page. The comparison stops before it exceeds the eight-page or 16,384-link budget at either endpoint and withholds impact changes when a page remains.

### Attach format evidence to an identity event

Apply `0019_identity_format_evidence.sql` after `0006_formats.sql` and `0017_identity_journal.sql`. Use `put-format` to store the synthetic report first. Declare its numeric run and zero-based sample position against an existing assignment event. The effective time must be at or after the assignment and the sample observation.

```sh
printf '%s\n' '{"schema_version":1,"event":101,"prior":0,"effective_ns":1700000005000000000,"source":{"run":401,"position":0}}' |
  ds-pg-store declare-identity-format /ABS/SOCKET_DIR 55436 postgres
printf '%s\n' '{"schema_version":1,"asset":7,"effective_ns":1700000005000000000,"through":1,"with_format_evidence":true}' |
  ds-pg-store identity-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security-desktop --identity-snapshot
```

Use the returned format sequence as `prior` for a correction or a withdrawal. A withdrawal supplies `"source":null`. An identical retry returns the saved sequence. Declarations apply to their exact identity event, so a later assignment has its own format evidence. Each synthetic view contains the redacted sample and sequence, with the source run omitted.

Both `identity-snapshot` and `identity-comparison-snapshot` accept `with_format_evidence` to use the latest format sequence or `formats_through` to replay a fixed sequence. Keep the identity, format and any workload cutoffs when continuing a page. Comparison export pins all requested sequences across both dates and supports the sealed CLI, native desktop and stored comparison commands.

Pipe the same identity page to `dumbest-security from-identity-snapshot find-evidence kdbx-header` to select memberships carrying that declared label. The CLI searches the validated page offline and includes each match's receipt. [Identity page search](catalog.md#find-declared-evidence-on-an-identity-page)

When the export also requests `with_references` or `references_through`, `from-identity-snapshot impact-evidence kdbx-header` groups declared workload references to the matching occurrences. The offline reader uses the membership page and its original cutoffs. [Identity evidence impact](catalog.md#trace-workload-references-to-members-with-declared-evidence)

### Trace identity impact from archived format observations

Apply `0024_occurrence_formats.sql` after `0004_scan.sql` and import redacted observations for the captured occurrences. Use the existing identity journal and, for workload impact, the workload reference receipts from `0018_workload_receipts.sql`. Request `with_verified_formats` for the latest observation cutoff or `verified_formats_through` for a pinned cutoff.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"asset":7,"effective_ns":1700000005000000000,"with_references":true,"with_verified_formats":true}' |
  ds-pg-store identity-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-identity-snapshot impact-verified-evidence json-object

printf '%s\n' '{"schema_version":1,"asset":7,"earlier_ns":1700000003000000000,"later_ns":1700000005000000000,"with_references":true,"verified_formats_through":3}' |
  ds-pg-store identity-comparison-snapshot /ABS/SOCKET_DIR 55436 postgres |
  dumbest-security from-identity-comparison-snapshot workloads --verified-evidence json-object
```

The broker selects observations by capture and ordinal. Among imports visible at the observation cutoff, the highest original source sequence wins, even when an older sample was imported later. The identity pages carry the PostgreSQL receipt and the selected sample's actual observation date. That date can be later than the date used to resolve effective identity membership and references. An unobserved member remains in the graph and contributes to the page's coverage.

Use `--second-label LABEL` or `--observed-by-effective-time` in the receiving offline reader to narrow the results. The optional time bound uses each identity endpoint's effective date and reports observations excluded by that date. Both options operate on the existing portable snapshot at its saved cutoffs.

Keep `context.through`, `context.references_through` and `verified_formats.through` from the returned page when continuing with `context.next_after`. When including identity format declarations, also retain `formats.through`. The comparison applies the same cutoffs to both dates and all their pages. The exported page and comparison also feed the existing `--identity-snapshot` and `--identity-comparison-snapshot` desktop views on Unix and private TLS workflows.

## Synthetic identity comparisons

Apply migration `0016_identity_comparison.sql` after `0003_coverage.sql` in a dedicated synthetic database. The broker accepts one comparison of up to 6 MiB over an anonymous pipe and checks its structure before the database protocol starts. Versions 1 and 2 carry effective membership, workload references and the cutoffs used to derive potential impact. Version 2 adds declared format evidence. Both versions use self-contained reports and require only the archive table for replay.

```sh
set -o pipefail
dumbest-security identity-comparison-snapshot DB KEYS domain.synthetic 7 START END --with-references --with-format-evidence |
  ds-pg-store put-identity-comparison /ABS/SOCKET_DIR 55436 postgres 41
ds-pg-store get-identity-comparison /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-identity-comparison-snapshot
```

Version 3 also stores verified occurrence observations. Generate it with [`identity-comparison-snapshot`](#trace-identity-impact-from-archived-format-observations) against the same PostgreSQL catalog that will store it. The comparison's capture IDs and journal receipts identify records in that catalog. Archive, reopen and list reconstruct the supplied pages at their original cutoffs under the same transaction. The broker checks every selected membership, reference and sample, including the lookahead report used for pagination. New journal entries leave the archived selection reproducible.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"asset":7,"earlier_ns":1700000003000000000,"later_ns":1700000005000000000,"with_references":true,"verified_formats_through":3}' |
  ds-pg-store identity-comparison-snapshot /ABS/SOCKET_DIR 55436 postgres |
  ds-pg-store put-identity-comparison /ABS/SOCKET_DIR 55436 postgres 42
ds-pg-store get-identity-comparison /ABS/SOCKET_DIR 55436 postgres 42 |
  dumbest-security from-identity-comparison-snapshot workloads --verified-evidence json-object
```

Only the separate broker uses the database connection. Both the Unix socket and private TCP modes use the same validated record and a positive numeric run ID. The role has SELECT and INSERT on the dedicated table. The broker accepts identical retries, refuses conflicting writes and checks the canonical stored bytes on reopening or listing. `list-identity-comparisons SOCKET_DIR PORT DATABASE [AFTER_RUN]` returns up to four summaries per page in numeric run order, including the selected `formats_through` or `verified_formats_through` cutoffs. The read command requires an anonymous output pipe and also feeds the native viewer. [Encrypted catalog commands](catalog.md#save-and-reopen-a-synthetic-identity-comparison)

For saved or freshly exported comparisons with both journals included, `from-identity-comparison-snapshot workloads --evidence LABEL` filters each date by its effective format declarations. Both the filtering and the comparison run in the offline reader. [Evidence-filtered workload comparison](catalog.md#compare-workload-versions-by-declared-format-evidence)

Set `with_membership_decisions` to true on the comparison request to export version 5. The broker reads each one-sided occurrence's decision at the other date from the same journal prefix. The archive, read and list commands replay the endpoint membership pages and those additional decisions against the originating PostgreSQL catalog, including the listing's lookahead. Both the Unix socket and private TLS workflows support the same typed comparisons.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"asset":7,"earlier_ns":1700000003000000000,"later_ns":1700000007000000000,"with_references":true,"with_membership_decisions":true}' |
  ds-pg-store identity-comparison-snapshot "$socket_dir" "$port" "$database" |
  dumbest-security from-identity-comparison-snapshot workloads
~~~

### Review workload continuity with a bound file object

Apply `0048_workload_object_source.sql` after the scan migration. Save each exact scan projection and its workload references in PostgreSQL, then transfer the outcome of the local file-object check. In this example the producer's captures 1 and 2 were imported under runs 901 and 310.

```sh
set -o pipefail
dumbest-security export-workload-object-source DB KEYS domain.synthetic reference.1.17.00000 reference.2.19.00001 901 310 |
  ds-pg-store put-workload-object-source "$socket_dir" "$port" "$database"
```

The export uses a trusted SQLCipher catalog with protected file-object observations for both selected occurrences. It carries the two portable scans, original capture and occurrence numbers and a location-comparison outcome. PostgreSQL compares the full scan projections before binding the outcome to the two destination positions. Identical retries succeed. Conflicting writes are refused.

Request a comparison with an explicit workload pairing. Use the destination reference IDs and an observation time at or after both references were observed.

```sh
printf '%s\n' '{"schema_version":1,"comparison":{"schema_version":1,"asset":7,"earlier_ns":1700000003000000000,"later_ns":1700000007000000000,"with_references":true},"reviews":[{"before":"reference.901.17.00000","after":"reference.310.19.00001","observed_ns":1700000008000000000}]}' |
  ds-pg-store identity-comparison-snapshot "$socket_dir" "$port" "$database" |
  ds-pg-store put-identity-comparison "$socket_dir" "$port" "$database" 220
ds-pg-store get-identity-comparison "$socket_dir" "$port" "$database" 220 |
  dumbest-security from-identity-comparison-snapshot workloads
```

The broker verifies the imported object outcome and both effective references in one transaction. The reader groups the declared workload pair while keeping each capture's workload ID and original assertions. Archive, reopen and list check both the pinned journal evidence and the stored object sources. Use the comparison's original identity and reference cutoffs to replay it after new declarations. The queries support up to 32 reviewed pairs.

## Synthetic credential reuse reports

Apply migration `0007_credential_reuse.sql` after `0003_coverage.sql` in the disposable database. `put-reuse` accepts the same bounded [synthetic equality snapshot](credential-reuse.md#reopen-redacted-evidence) as SQLCipher. The worker validates the anonymous input before starting the PostgreSQL protocol. The dedicated table grants the role SELECT and INSERT. The worker checks the table contract and permissions under a relation lock, and revalidates the stored snapshot on reads.

```sh
set -o pipefail
dumbest-security synthetic-credential-reuse-file 2026-03-01T00:00:00Z synthetic-frame snapshot |
  ds-pg-store put-reuse /ABS/SOCKET_DIR 55436 postgres 92
ds-pg-store list-reuse /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-reuse /ABS/SOCKET_DIR 55436 postgres 92 |
  dumbest-security from-credential-reuse-snapshot lineage version.00
```

The projection contains synthetic equality evidence from within one capture or [between two selected captures](credential-reuse.md#compare-two-synthetic-captures). Observation positions are local to the report. The broker also stores and reopens [version 3 reports](credential-reuse.md#compare-credential-literals-from-recorded-occurrences) with the original SQLCipher capture and occurrence positions. Identical retries succeed and conflicting writes are refused. Run numbers belong to the reuse collection. `list-reuse` returns up to 100 summaries in ascending numerical order. Supply `next_after` as the final argument to continue.

### Review reuse against the identity journal

`reuse-review` reads one stored version 1 or 2 synthetic reuse report and from two to 64 explicit specimen slot and identity event pairs. The broker review requires the coverage, scan, reuse and identity-journal tables installed by migrations `0003`, `0004`, `0007` and `0017`. The existing relation and role checks apply to all four tables in one transaction. The request is a version 1 JSON object of up to 4 KiB on anonymous stdin. The run number selects the reuse report.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"through":17,"selections":[{"slot":0,"event":11},{"slot":2,"event":13}]}' |
  ds-pg-store reuse-review /ABS/SOCKET_DIR 55436 postgres 92 |
  dumbest-security from-reuse-review
```

The broker checks each event at its specimen's observation time and verifies the stored capture position and completion date. Omit `through` to use the current identity sequence. Supply the returned sequence to replay the review after new events. The export contains the redacted report and selected receipts. The CLI and `dumbest-security-desktop --reuse-review` derive the matches offline from the same anonymous-pipe format as SQLCipher. Private TCP uses the same JSON as the typed projection inside the credential frame.

### Review reuse from two bound scan captures

Apply `0047_credential_reuse_source.sql` after `0004` and `0007`. For the review, also apply the lineage, identity journal and workload receipt migrations `0005`, `0017` and `0018`. Transfer the exact portable scan for each capture with `put-scan` before binding the version 3 reuse report. The SQLCipher exporter checks that every selected ordinal has tracked file evidence. The broker compares both scan projections with its saved scans before it writes the report and binds both scan IDs in one transaction.

```sh
set -o pipefail
dumbest-security export-reuse-source DB KEYS domain.synthetic REPORT 801 802 |
  ds-pg-store put-reuse-source "$socket_dir" "$port" "$database" 88

printf '%s\n' '{"schema_version":1,"through":4,"with_references":true,"references_through":2}' |
  ds-pg-store review-recorded-reuse "$socket_dir" "$port" "$database" 88 |
  dumbest-security from-reuse-review
```

`get-reuse-source` reopens the bound transfer on anonymous stdout. Identical imports keep their original binding. An existing standalone report becomes bound only after an explicit import with matching report and scan projections. `review-recorded-reuse` preserves the producer's capture IDs and occurrences. It selects effective identity decisions from the two bound destination scans at the original capture times. Use the PostgreSQL identity cutoff `through` and, with `with_references`, its separate `references_through` receipt cutoff. An omitted cutoff selects the committed journal head. Missing decisions, withdrawals, partial coverage and equal-specimen matches remain visible in the sealed CLI and desktop review. Workload references remain attached to their own occurrences. [SQLCipher source workflow](catalog.md#resolve-every-recorded-occurrence)

### Store a completed reuse review

Apply `0025_credential_reuse_review.sql` after `0003_coverage.sql` in the disposable database. `put-reuse-review` validates the [same typed review](catalog.md#store-a-completed-reuse-review) as SQLCipher before starting the PostgreSQL protocol. The dedicated table grants SELECT and INSERT. It preserves the archived positions and cutoffs for offline replay. Run numbers in the stored review refer to its producer's captures and journal.

```sh
set -o pipefail
dumbest-security reuse-review DB KEYS domain.synthetic 92 --recorded --with-references |
  ds-pg-store put-reuse-review /ABS/SOCKET_DIR 55436 postgres 41
ds-pg-store list-reuse-reviews /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-reuse-review /ABS/SOCKET_DIR 55436 postgres 41 |
  dumbest-security from-reuse-review
```

The broker revalidates the stored review on reopening, and `get-reuse-review` requires anonymous stdout. Identical retries succeed. Write conflicts are refused in the same transaction. Listings return up to 100 summaries in numerical run order, with an exclusive `next_after` cursor. For private TCP, the authenticated frame carries the same typed payload. A saved review carries the producer's evidence claims and stays in the authorized environment.

## Synthetic OpenPGP inventories

Apply migration `0008_openpgp.sql` after `0003_coverage.sql` in the disposable database. `put-openpgp` accepts the same [redacted inventory snapshot](openpgp.md#save-and-reopen-a-redacted-inventory) as the encrypted local catalog, on anonymous stdin. The worker validates the snapshot before starting the PostgreSQL protocol. The dedicated table grants SELECT and INSERT. The broker checks the table contract and permissions and revalidates the stored snapshot on reads.

```sh
set -o pipefail
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-keybox-v1.kbx snapshot |
  ds-pg-store put-openpgp /ABS/SOCKET_DIR 55436 postgres 93
ds-pg-store get-openpgp /ABS/SOCKET_DIR 55436 postgres 93 |
  dumbest-security from-openpgp-snapshot inventory
```

Identical retries succeed and conflicting writes are refused. Run numbers belong to the OpenPGP collection. `list-openpgp` returns up to 100 summaries in ascending numerical order. Supply `next_after` as the final argument to continue. These commands carry report-local numeric metadata and fixed labels.

The same collection accepts [paired OpenPGP snapshots](openpgp.md#compare-two-synthetic-openpgp-captures) within the existing 16 KiB bound. Pipe `get-openpgp` to `from-openpgp-snapshot comparison` to replay the stored key groups.

Version 4 [recorded OpenPGP inventories](openpgp.md#inventory-keys-at-recorded-file-occurrences) use the same commands and the existing 16 KiB limit. The broker archives numeric source positions and redacted packet and binding metadata. Capture IDs refer to the producing local catalog. Listings show `recorded_files`, and `from-openpgp-snapshot inventory` shows positions, encoding and coverage for each file.

Version 5 [comparisons of recorded captures](openpgp.md#compare-openpgp-keys-across-recorded-file-captures) use the same table and limit. The report retains the two local capture IDs, the selected files and the matched groups. Listings include `later_recorded_files`. The offline reader and desktop reconstruct the two dated views from the archived projection.

### Reopen OpenPGP workload reviews

Apply `0028_openpgp_source.sql` after the coverage, scan and OpenPGP migrations `0003`, `0004` and `0008`. Workload replay also needs the lineage and receipt migrations `0005`, `0017` and `0018`. Use a disposable synthetic database. The example uses 41 for the archived scan and 93 for the OpenPGP report.

```sh
set -o pipefail
dumbest-security get-lineage DB KEYS domain.synthetic SCAN |
  ds-pg-store put-lineage-with-receipt /ABS/SOCKET_DIR 55436 postgres 41
dumbest-security observe-occurrence-openpgp DB KEYS domain.synthetic SCAN OBSERVED_AT \
  source 41 -- occ.00000 /ABS/SYNTHETIC.kbx occ.00001 /ABS/SYNTHETIC.asc |
  ds-pg-store put-openpgp-source /ABS/SOCKET_DIR 55436 postgres 93

printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-openpgp-workloads /ABS/SOCKET_DIR 55436 postgres 93 |
  dumbest-security from-openpgp-workload-review
```

The explicit source export verifies the selected file versions and reads the originating scan in the same SQLCipher transaction. It contains the full redacted scan, destination run number and a version 4 inventory. The broker matches the entire scan against the archived run and atomically stores the inventory and its immutable association. An identical retry succeeds. A different report or destination association is refused.

The review reopens the associated scan and inventory, checks their capture attributes and reads the PostgreSQL declaration receipt. The optional JSON fields `effective_at` and `known_at` use RFC3339 and default to the OpenPGP observation time. Use `references_through` to pin the PostgreSQL journal cutoff, including zero for an earlier review. The result retains the local capture number and original packet positions. Pass it to the same [offline CLI or Wayland reader](openpgp.md#trace-declared-workloads-from-recorded-openpgp-keys) or use it as one endpoint of an [offline workload comparison](openpgp.md#compare-declared-openpgp-workloads-across-captures). The isolated private TLS worker accepts the same operations through its framed input.

### Review GnuPG keyrings

Archive the GnuPG file declarations with [`put-format-lineage-source`](#bind-recorded-format-lineage-to-a-scan) and the OpenPGP inventory with `put-openpgp-source`. Bind both reports to the same numeric PostgreSQL scan ID. The example uses configuration report 72 and inventory report 93.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"inventory_run":93}' |
  ds-pg-store review-gnupg-keyrings /ABS/SOCKET_DIR 55436 postgres 72 |
  dumbest-security from-gnupg-keyrings report
```

The broker verifies both source bindings and the archived scan, then exports the redacted review on an anonymous pipe. The same projection opens in the [offline CLI and desktop](catalog.md#review-public-keys-in-declared-gnupg-keyrings).

### Compare GnuPG keyrings across archived scans

Apply `0041_openpgp_pair_source.sql` as owner after the coverage, scan and OpenPGP migrations `0003`, `0004` and `0008` in the disposable database. Apply the [format lineage migrations](#bind-recorded-format-lineage-to-a-scan) for both configuration reports. In this example, the destination scan IDs are 41 and 42.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic EARLIER_CAPTURE |
  ds-pg-store put-scan /ABS/SOCKET_DIR 55436 postgres 41
dumbest-security snapshot DB KEYS domain.synthetic LATER_CAPTURE |
  ds-pg-store put-scan /ABS/SOCKET_DIR 55436 postgres 42

dumbest-security export-format-lineage-source DB KEYS domain.synthetic EARLIER_CONFIG 41 |
  ds-pg-store put-format-lineage-source /ABS/SOCKET_DIR 55436 postgres 601
dumbest-security export-format-lineage-source DB KEYS domain.synthetic LATER_CONFIG 42 |
  ds-pg-store put-format-lineage-source /ABS/SOCKET_DIR 55436 postgres 602
dumbest-security export-openpgp-pair-source DB KEYS domain.synthetic OPENPGP_PAIR 41 42 |
  ds-pg-store put-openpgp-pair-source /ABS/SOCKET_DIR 55436 postgres 603

printf '%s\n' '{"schema_version":1,"later_configuration_run":602,"key_pair_run":603}' |
  ds-pg-store compare-gnupg-keyrings /ABS/SOCKET_DIR 55436 postgres 601 |
  dumbest-security from-gnupg-keyring-comparison report
```

The export verifies the recorded file positions against both locally tracked scans and sends the two redacted scan projections with the version 5 OpenPGP pair. The broker checks each projection against its named PostgreSQL scan and commits the pair with the ordered source IDs in one transaction. Identical retries succeed. Conflicting bindings are refused. Replay requires the configuration reports to bind to those exact scan IDs, even when two stored scan projections have identical metadata. The broker exports the same typed comparison as SQLCipher. Use the [offline queries and desktop view](catalog.md#compare-declared-gnupg-keyrings-across-captures) to follow the evidence.

### Archive a GnuPG keyring comparison

Apply `0042_gnupg_keyring_comparison.sql` as owner after the format lineage source and OpenPGP pair source migrations `0032` and `0041`. The archive request uses the configuration and pair run numbers as decimal strings. The example uses the three reports from the previous section.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"earlier_configuration":"601","later_configuration":"602","key_pair":"603"}' |
  ds-pg-store save-gnupg-keyring-comparison /ABS/SOCKET_DIR 55436 postgres 604
ds-pg-store list-gnupg-keyring-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-gnupg-keyring-comparison /ABS/SOCKET_DIR 55436 postgres 604 |
  dumbest-security from-gnupg-keyring-comparison report
```

The archive retains the exact report IDs, ordered scan bindings and canonical comparison. Reads revalidate these records before returning the [same offline replay format as SQLCipher](catalog.md#archive-a-gnupg-keyring-comparison). Identical retries succeed, including racing submissions of the same review. Pages return up to four summaries in numeric archive ID order.

### Archive a recorded GnuPG ownertrust review

Apply `0043_gnupg_ownertrust.sql` as owner after `0004_scan.sql` in the dedicated synthetic database. Export the recorded review from an [encrypted format 39 catalog](catalog.md#archive-gnupg-ownertrust-from-a-recorded-capture). The example uses SQLite capture `trust-scan`, archive `trust-review`, PostgreSQL scan number 71 and PostgreSQL archive number 80.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic trust-scan |
  ds-pg-store put-scan /ABS/SOCKET_DIR 55436 postgres 71
dumbest-security get-gnupg-ownertrust DB KEYS domain.synthetic trust-review source 71 |
  ds-pg-store put-gnupg-ownertrust /ABS/SOCKET_DIR 55436 postgres 80
ds-pg-store get-gnupg-ownertrust /ABS/SOCKET_DIR 55436 postgres 80 |
  dumbest-security from-gnupg-ownertrust report
```

The source envelope contains the two recorded positions, the version 2 review and the exact redacted scan projection. The broker checks the positions, capture metadata and named scan projection before inserting the archive. It stores the canonical envelope with a foreign key to that scan under a role with `SELECT` and `INSERT`. Identical retries succeed and conflicting archive IDs are refused, including attempts to bind an existing review to a different scan with identical metadata. Reopening also refuses a change to the stored profile order. The broker receives the local catalog's attestation about the file versions. Raw ownertrust, fingerprints, paths, key bytes and protected file-version tags stay with the offline producer.

Replay emits the version 2 review on an anonymous pipe. Use `dumbest-security-desktop --gnupg-ownertrust` to follow it in the local explorer. The checked private TLS broker uses the same typed operation and privileges.

### Archive a GnuPG ownertrust comparison

Apply `0044_gnupg_ownertrust_comparison.sql` as owner after `0004_scan.sql` in the dedicated synthetic database. Start with a [format 40 comparison archive](catalog.md#archive-a-recorded-gnupg-ownertrust-comparison) and submit its two path-free scan projections under separate PostgreSQL scan numbers.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic early-scan |
  ds-pg-store put-scan /ABS/SOCKET_DIR 55436 postgres 71
dumbest-security snapshot DB KEYS domain.synthetic late-scan |
  ds-pg-store put-scan /ABS/SOCKET_DIR 55436 postgres 72
dumbest-security get-gnupg-ownertrust-comparison DB KEYS domain.synthetic trust-comparison source 71 72 |
  ds-pg-store put-gnupg-ownertrust-comparison /ABS/SOCKET_DIR 55436 postgres 81
ds-pg-store list-gnupg-ownertrust-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-gnupg-ownertrust-comparison /ABS/SOCKET_DIR 55436 postgres 81 |
  dumbest-security from-gnupg-ownertrust-comparison impact key.00
```

The broker verifies both named scan projections and all four recorded positions. It retains the ordered numeric bindings with the canonical archive, and identical submissions reuse the same row. Reopening checks both bindings and projections, including the recorded profile order. Matching metadata under a different scan number is insufficient. The comparison uses the producer's observations of key equality and tracked file versions. Raw keyrings, ownertrust text, paths and protected tags stay with the offline producer. The private TLS broker accepts the same framed operations.

The list returns up to four summaries in numeric archive ID order. Pass `next_after` as the final argument to resume after that ID. The broker selects up to five IDs, including the first beyond the page, and verifies each archive with its two scan projections before emitting the page. Summary dates, capture sequences and declaration counts use the same fields as the local catalog.

### Archive OpenPGP workload comparisons

Apply `0029_openpgp_workload_comparison.sql` after `0003_coverage.sql` in the disposable database. Send the bounded [portable comparison](openpgp.md#compare-declared-openpgp-workloads-across-captures) produced by `compare-openpgp-workload-reviews --snapshot` on an anonymous pipe. The broker validates both review endpoints against the paired key observation and archives the comparison under its own numeric run ID. The original source catalogs and their receipt cutoffs retain their meaning in the archived projection.

```sh
set -o pipefail
cat SYNTHETIC-COMPARISON.json |
  ds-pg-store put-openpgp-workload-comparison /ABS/SOCKET_DIR 55436 postgres 94
ds-pg-store list-openpgp-workload-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-openpgp-workload-comparison /ABS/SOCKET_DIR 55436 postgres 94 |
  dumbest-security from-openpgp-workload-comparison
```

An identical retry succeeds. A conflicting run is refused. List pages contain up to 16 summaries in ascending numerical order. Use the returned `next_after` as the final argument to continue. Replay uses the archived projections and the explicit alignment. The checked private TLS broker accepts the same framed operations.

## Synthetic SSH inventories

Apply migration `0009_ssh.sql` after `0003_coverage.sql` in the disposable database. `put-ssh` accepts one [redacted SSH snapshot](ssh.md#save-and-reopen-a-redacted-inventory) of up to 8 KiB on anonymous stdin. The broker validates the snapshot before starting the PostgreSQL protocol. It checks the table and role privileges and revalidates stored bytes before returning a report or summary.

```sh
set -o pipefail
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z public \
  fixtures/ssh-public-v1.txt snapshot |
  ds-pg-store put-ssh /ABS/SOCKET_DIR 55436 postgres 94
ds-pg-store list-ssh /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-ssh /ABS/SOCKET_DIR 55436 postgres 94 |
  dumbest-security from-ssh-snapshot identity entry.00
```

Identical retries succeed and conflicting reports are refused. SSH run numbers belong to their own collection. `list-ssh` returns up to 100 summaries in ascending numerical order. Supply `next_after` as the final argument to continue. The catalog receives only the closed snapshot fields and report-local key numbers. The same migration supports [known-hosts reports](ssh.md#inventory-synthetic-known-hosts) and [two-capture comparisons](ssh.md#compare-two-synthetic-captures).

[Recorded SSH inventories](ssh.md#inventory-public-keys-at-recorded-file-occurrences) can use the same archive with version 5. Their source capture sequence refers to the producing local catalog. Replay retains that sequence and the file and line numbers as part of the report.

[Recorded SSH comparisons](ssh.md#compare-ssh-keys-across-recorded-file-captures) use version 6 in the same archive. The broker validates the typed source positions and per-entry flags. Both capture sequences retain their meaning in the producing catalog.

[OpenSSH certificate inventories](ssh.md#inventory-synthetic-openssh-certificates) use version 7, or version 8 with recorded positions. They use the existing SSH archive and report-local certificate IDs.

### Trace workloads from recorded SSH inventories

Apply **0030_ssh_source.sql** after **0004_scan.sql** and **0009_ssh.sql**. Apply **0005_lineage.sql**, **0017_identity_journal.sql** and **0018_workload_receipts.sql** for the declaration review. Archive the scan and attach the declarations from the same source capture. An explicit import binds one recorded SSH key or certificate inventory to that stored scan and preserves the producer's capture sequence.

~~~sh
set -o pipefail
dumbest-security get-lineage DB KEYS domain.synthetic SCAN |
  ds-pg-store put-lineage-with-receipt /ABS/SOCKET_DIR 55436 postgres 41

dumbest-security export-ssh-source DB KEYS domain.synthetic SSH-REPORT 41 |
  ds-pg-store put-ssh-source /ABS/SOCKET_DIR 55436 postgres 94
printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-ssh-workloads /ABS/SOCKET_DIR 55436 postgres 94 |
  dumbest-security from-ssh-workload-review
~~~

The broker compares the portable capture with the stored scan and commits the inventory and source binding together. Identical retries succeed. Conflicting bindings are refused. The request uses the same dates as SQLCipher. Use the PostgreSQL **references_through** from the returned report to replay that catalog's receipt prefix. The checked private TLS broker supports the same operations. The output uses the [same offline review and desktop reader](ssh.md#trace-declared-workloads-from-archived-ssh-keys).

### Trace known-hosts keys to recorded client configuration

Import the [recorded format lineage](#bind-recorded-format-lineage-to-a-scan) and the [recorded SSH inventory](#trace-workloads-from-recorded-ssh-inventories) through their source envelopes. Bind both reports to the same PostgreSQL scan ID. Supply the numeric SSH report ID in the request and the numeric configuration report ID as the final broker argument.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"inventory_run":602}' |
  ds-pg-store review-ssh-config-known-hosts ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-known-hosts report
```

The broker validates both stored source bindings in one transaction and sends the paired redacted records through an anonymous pipe. The offline CLI or desktop derives the coverage and graph from those records. The review requires a recorded OpenSSH client configuration and a recorded `known-hosts` inventory. [OpenSSH coverage and impact](ssh.md#trace-known-hosts-keys-to-client-configuration-blocks)

### Trace certificates to recorded client configuration

Import the [recorded format lineage](#bind-recorded-format-lineage-to-a-scan) and the [recorded certificate inventory](ssh.md#inventory-synthetic-openssh-certificates) with `put-format-lineage-source` and `put-ssh-source`. Bind both archives to the same PostgreSQL scan ID. In this example, the configuration report ID is 601 and the certificate inventory ID is 602.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"inventory_run":602}' |
  ds-pg-store review-ssh-config-certificates ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-certificates impact certificate.00
```

The broker validates the stored source bindings in one transaction. The offline CLI or desktop assembles the certificate, file and configuration links from the redacted records. See the [SQLCipher review and desktop view](ssh.md#trace-certificates-to-client-configuration-blocks).

### Trace authorized keys to recorded server configuration

Import the server configuration with `put-format-lineage-source` and the `authorized-keys` inventory with `put-ssh-source`. Bind both to the same scan ID. Use the configuration report ID as the final broker argument and send the inventory report ID in the request.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"inventory_run":602}' |
  ds-pg-store review-ssh-config-authorized-keys ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-authorized-keys report
```

The broker verifies the scan bindings before returning the version 3 review. The CLI and desktop rebuild the same graph as SQLCipher. [Supported declarations and impact](ssh.md#trace-authorized-key-files-to-server-configuration)

### Compare authorized keys and server declarations

Import the two recorded server configurations with `put-format-lineage-source`. Export the `authorized-keys` pair with `export-ssh-pair-source` and import it through `put-ssh-pair-source`. The broker checks that the two configuration sources match the two scans registered for the pair, in order.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"later_configuration_run":602,"key_pair_run":603}' |
  ds-pg-store compare-ssh-config-authorized-keys ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-authorized-keys-comparison report
```

This comparison uses the [SSH pair source migration](#compare-known-hosts-keys-and-client-declarations) and returns the same version 2 snapshot as the local catalog. [CLI and desktop replay](ssh.md#compare-authorized-keys-and-declarations-across-captures)

### Trace server certificate authorities and revoked keys

Bind a server configuration and a `public` SSH inventory to the same scan using `put-format-lineage-source` and `put-ssh-source`. Use the numeric configuration report ID as the final broker argument and the inventory ID in the request.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"inventory_run":602}' |
  ds-pg-store review-ssh-config-server-key-policy ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-server-key-policy report
```

The broker verifies both source bindings and returns the version 4 review for replay in the CLI or desktop. [Server key policy evidence](ssh.md#trace-server-certificate-authorities-and-revoked-keys)

### Compare known-hosts keys and client declarations

Apply `0038_ssh_pair_source.sql` as owner after `0004_scan.sql` and `0009_ssh.sql` in the disposable database. Apply the [format lineage migrations](#bind-recorded-format-lineage-to-a-scan) for the two configuration reports. In this example, the earlier and later PostgreSQL scan IDs are 41 and 42.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic EARLIER_CAPTURE |
  ds-pg-store put-scan ABS_SOCKET PORT DBNAME 41
dumbest-security snapshot DB KEYS domain.synthetic LATER_CAPTURE |
  ds-pg-store put-scan ABS_SOCKET PORT DBNAME 42

dumbest-security export-format-lineage-source DB KEYS domain.synthetic EARLIER_CONFIG 41 |
  ds-pg-store put-format-lineage-source ABS_SOCKET PORT DBNAME 601
dumbest-security export-format-lineage-source DB KEYS domain.synthetic LATER_CONFIG 42 |
  ds-pg-store put-format-lineage-source ABS_SOCKET PORT DBNAME 602
dumbest-security export-ssh-pair-source DB KEYS domain.synthetic SSH_PAIR 41 42 |
  ds-pg-store put-ssh-pair-source ABS_SOCKET PORT DBNAME 603

printf '%s\n' '{"schema_version":1,"later_configuration_run":602,"key_pair_run":603}' |
  ds-pg-store compare-ssh-config-known-hosts ABS_SOCKET PORT DBNAME 601 |
  dumbest-security from-ssh-config-known-hosts-comparison report
```

The pair import compares both portable scans with their stored projections and commits the redacted SSH pair and its ordered scan IDs together. Identical retries succeed. A different pair or source binding for the same SSH run is refused. The comparison validates the pair's bindings against the configuration sources in one transaction and returns the same portable record as SQLCipher. The checked private TLS broker supports the same framed operations. [CLI and desktop replay](ssh.md#compare-known-hosts-keys-and-client-declarations)

## Synthetic X.509 reports

Apply migration `0010_x509.sql` after `0003_coverage.sql` in the disposable database. `put-x509` accepts one [redacted certificate report](pki.md#save-and-reopen-a-redacted-certificate-report) of up to 8 KiB on anonymous stdin. The broker validates the report before starting the PostgreSQL protocol. `get-x509` reopens it and `list-x509` returns up to 100 summaries in ascending numerical run order. Partial PKCS#12 reports retain their unread encrypted safe counts when reopened and listed. Supply `next_after` to continue a listing. The dedicated role can select and insert reports under the existing broker checks. Identical retries succeed and a report that conflicts with the original run is refused.

```sh
set -o pipefail
dumbest-security synthetic-pki-file 2026-03-01T00:00:00Z /ABS/SYNTHETIC-BUNDLE snapshot |
  ds-pg-store put-x509 /ABS/SOCKET_DIR 55436 postgres 95
ds-pg-store list-x509 /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-x509 /ABS/SOCKET_DIR 55436 postgres 95 |
  dumbest-security from-x509-snapshot lineage certificate.0
```

The same collection accepts [verified reports with declared consumers](pki.md#trace-declared-consumers-of-a-verified-certificate-path). Pipe `get-x509` to `from-x509-snapshot impact` to follow the saved path from an issuer version.

Use `from-x509-snapshot revocation` to reopen [CRL evidence](pki.md#attribute-crl-checks-and-review-a-revoked-path) and affected declarations. The same migration accepts [recorded verification](pki.md#verify-a-path-at-recorded-file-occurrences) with the original capture and file positions, for both verified paths and attributed revocation refusals.

### Reopen certificate workload reviews

Apply `0026_x509_source.sql` in a disposable synthetic database after `0003_coverage.sql`, `0004_scan.sql`, `0005_lineage.sql`, `0010_x509.sql`, `0017_identity_journal.sql` and `0018_workload_receipts.sql`. Export the original scan's saved declarations to the selected PostgreSQL scan number. Export the archived X.509 proof with that same destination scan number and store it under a separate report number.

```sh
set -o pipefail
dumbest-security get-lineage DB KEYS domain.synthetic SCAN |
  ds-pg-store put-lineage-with-receipt /ABS/SOCKET_DIR 55436 postgres 41
dumbest-security export-x509-source DB KEYS domain.synthetic X509_RUN 41 |
  ds-pg-store put-x509-source /ABS/SOCKET_DIR 55436 postgres 95

printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-x509-workloads /ABS/SOCKET_DIR 55436 postgres 95 |
  dumbest-security from-x509-workload-review report
```

The export checks the original SQLCipher capture and every selected tracked position in one read-only transaction. It carries the redacted scan, proof and explicit destination scan number. The broker matches the entire scan projection and atomically stores the proof and its binding to that scan. An identical retry succeeds. A conflicting report or scan binding causes refusal. Several reports can bind to the same scan.

The review reopens the bound scan and proof, rechecks their capture attributes and reads the visible reference receipt. The request accepts `references_through` for the PostgreSQL attachment cutoff and `known_at` for evidence dates. The original source capture number stays in the X.509 positions. Reference receipt numbers come from the PostgreSQL catalog. Use the same offline CLI or desktop reader as for a [local review](pki.md#trace-catalog-workloads-from-a-recorded-certificate-path). The checked private TLS broker accepts the same framed operations.

The same transfer accepts a [recorded certificate inventory](pki.md#trace-declared-consumers-of-an-inventoried-certificate) as source version 3. The broker binds the original certificate positions to the exact saved scan. The resulting review follows declared file dependencies and retains inventory coverage, including unread encrypted safes when present.

Pipe the same review to `from-x509-workload-review expiry RFC3339 --within-days 30` to [evaluate the recorded certificate dates](pki.md#review-certificate-expiry-and-declared-consumers). The offline reader preserves the destination receipt cutoff and the original file positions.

For a bound proof with recorded CRL checks, replay `report` to get the list's file ID. Use that ID with `from-x509-workload-review impact` to trace the list to the checked certificate and the consumers visible at the saved receipt cutoff.

### Review Java TLS certificates from archived reports

Use a [bound Java TLS report](#bind-recorded-format-lineage-to-a-scan) and a [recorded certificate inventory](pki.md#inventory-certificates-at-recorded-file-occurrences) from the same trusted producer and capture. The offline CLI checks the capture metadata on both records and reconstructs the certificate positions of the selected JKS files. The broker supplies only the redacted reports.

~~~sh
set -o pipefail
{
  ds-pg-store get-format-lineage "$socket_dir" "$port" "$database" 501
  ds-pg-store get-x509 "$socket_dir" "$port" "$database" 95
} | dumbest-security bind-java-tls-certificates snapshot |
  ds-pg-store put-x509 "$socket_dir" "$port" "$database" 96
ds-pg-store get-x509 "$socket_dir" "$port" "$database" 96 |
  dumbest-security from-x509-snapshot inventory
~~~

The archived version 8 snapshot records the Java file roles and certificate positions for independent offline replay. Version 9 also retains unread encrypted PKCS#12 counts on the original files. The same [inventory view](pki.md#review-certificates-in-java-tls-stores) exposes declared impact and the observation dates.

### Reopen Java TLS catalog workload reviews

Use the same scan transfer and migration for [certificate workload reviews](#reopen-certificate-workload-reviews). Export the version 8 Java TLS certificate inventory with `export-x509-source` and import it with `put-x509-source` using the destination scan number from the declarations. The transfer uses wire version 2 and preserves both the Java configuration and the selected store positions. The broker binds the inventory to the exact saved scan before it can read that scan's declaration receipt.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  ds-pg-store review-java-tls-workloads "$socket_dir" "$port" "$database" 96 |
  dumbest-security from-java-tls-workload-review report
```

The cutoff above selects attachment sequence 1 in the destination catalog. The request supports the same dates as the [SQLCipher review](pki.md#trace-catalog-workloads-from-java-tls-certificates). Its portable output holds the redacted inventory and scoped declarations and reopens offline in the CLI or desktop.

## Synthetic X.509 comparisons

Apply `0020_x509_comparison.sql` after `0003_coverage.sql` in the disposable database. The dedicated role can select and insert [paired certificate reports](pki.md#compare-two-synthetic-certificate-captures) under the broker's existing relation checks. The request and the exported comparison travel over anonymous pipes. The same operations work over a checked Unix socket and the private TLS path.

```sh
set -o pipefail
cat fixtures/x509-comparison-v1.json |
  ds-pg-store put-x509-comparison /ABS/SOCKET_DIR 55436 postgres 95
ds-pg-store list-x509-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-x509-comparison /ABS/SOCKET_DIR 55436 postgres 95 |
  dumbest-security from-x509-comparison comparison
```

The broker revalidates the portable record on insert and the canonical stored record on read. The same migration accepts [recorded certificate comparisons](pki.md#compare-certificates-at-recorded-file-occurrences) with both captures and their original file positions. Identical retries succeed and conflicting writes are refused. Listings return up to 100 summaries in numerical run order. Supply the returned `next_after` as the final argument to continue.

### Compare revocation checks from archived proofs

Use `get-x509-comparison` for the recorded certificate pair and `get-x509` for the earlier and later CRL proofs from the same trusted producer. Send those three records in order to the [offline revocation comparison](pki.md#compare-recorded-revocation-checks-across-captures). The existing migrations preserve the original captures, file positions and evaluation dates.

~~~sh
set -o pipefail
{
  ds-pg-store get-x509-comparison "$socket_dir" "$port" "$database" 401 &&
  ds-pg-store get-x509 "$socket_dir" "$port" "$database" 402 &&
  ds-pg-store get-x509 "$socket_dir" "$port" "$database" 403
} | dumbest-security compare-x509-revocations --snapshot |
  dumbest-security-desktop --x509-revocation-comparison
~~~

### Compare Java TLS workloads from PostgreSQL archives

Save the recorded certificate comparison through `put-x509-comparison` and bind each Java TLS inventory to its [own transferred scan](#reopen-java-tls-catalog-workload-reviews). The comparison itself runs in the offline CLI. Pin the attachment cutoffs in the destination catalog and supply the reviewed alignment as the fourth record.

```sh
set -o pipefail
{
  ds-pg-store get-x509-comparison "$socket_dir" "$port" "$database" 201 &&
  printf '%s\n' '{"schema_version":1,"references_through":1}' |
    ds-pg-store review-java-tls-workloads "$socket_dir" "$port" "$database" 77 &&
  printf '%s\n' '{"schema_version":1,"references_through":2}' |
    ds-pg-store review-java-tls-workloads "$socket_dir" "$port" "$database" 78 &&
  printf '%s\n' '{"workloads":[{"earlier":11,"later":19}],"files":[{"earlier":1,"later":2}]}'
} | dumbest-security compare-java-tls-workload-reviews --snapshot |
  dumbest-security from-java-tls-workload-comparison
```

The [portable comparison](pki.md#compare-java-tls-workloads-across-captures) carries both reviews, their exact recorded certificate comparison and the reviewed pairs. The inputs come from the existing PostgreSQL collections and can also be reopened independently.

### Store Java TLS workload comparisons

Apply `0037_java_tls_workload_comparison.sql` as owner after `0003_coverage.sql` in the disposable database. The broker uses SELECT and INSERT on its dedicated archive relation. It validates the versioned snapshot before connecting and checks the canonical snapshot on read. Use a positive numeric run ID.

```sh
set -o pipefail
cat sealed-comparison.json |
  ds-pg-store put-java-tls-workload-comparison "$socket_dir" "$port" "$database" 220
ds-pg-store list-java-tls-workload-comparisons "$socket_dir" "$port" "$database"
ds-pg-store get-java-tls-workload-comparison "$socket_dir" "$port" "$database" 220 |
  dumbest-security from-java-tls-workload-comparison
```

An identical retry succeeds. A conflicting snapshot for the same run ID is refused. The sealed export reopens in the same CLI and desktop readers as the [local archive](catalog.md#store-java-tls-workload-comparisons). The checked private TLS broker supports the same framed operations.

Verify the archive against the staged X.509 comparison and bound inventories using their numeric run IDs.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"201","earlier":"77","later":"78"}' |
  ds-pg-store replay-java-tls-workload-comparison "$socket_dir" "$port" "$database" 220 |
  dumbest-security from-java-tls-workload-comparison
```

Use the [scan, receipt and source migrations](#reopen-certificate-workload-reviews), the X.509 comparison migration `0020_x509_comparison.sql` and the Java TLS archive migration. In one repeatable-read transaction the broker verifies both scan bindings and reconstructs the reviews at the archive's effective, knowledge and attachment cutoffs. It returns the archived comparison only when both reviews and the stored X.509 comparison agree exactly, including certificate and public-key matches. The request names source reports in this catalog. Create the archive with reviews from this catalog if the destination assigned different receipt numbers.

## Synthetic KeePass inventories

Apply migration `0011_keepass.sql` after `0003_coverage.sql` in the disposable database. `put-keepass` receives the [redacted snapshot](vault-snapshots.md#reopen-a-redacted-keepass-snapshot) of up to 64 KiB on anonymous stdin. The broker validates it before starting the PostgreSQL protocol. The dedicated role can select and insert reports under the existing broker checks. Identical retries succeed and conflicting writes are refused. `list-keepass` returns up to 100 summaries in numerical run order. Supply `next_after` to continue.

```sh
set -o pipefail
cat fixtures/keepass-snapshot-v1.json |
  ds-pg-store put-keepass /ABS/SOCKET_DIR 55436 postgres 96
ds-pg-store get-keepass /ABS/SOCKET_DIR 55436 postgres 96 |
  dumbest-security from-keepass-snapshot lineage occ.00.03
```

The existing table also accepts a [recorded KeePass inventory](vault-snapshots.md#inventory-a-recorded-keepass-file-and-its-key-file). Versions 3 and 4 retain the original capture and file positions. A checked archive preserves those coordinates as supplied by the producer. Use `from-keepass-snapshot source` to inspect them offline.

### Review workloads for bound KeePass inventories

Apply `0034_keepass_source.sql` after `0004_scan.sql` and `0011_keepass.sql` in the dedicated synthetic database. Archive the source scan and attach the declarations using migrations `0005_lineage.sql`, `0017_identity_journal.sql` and `0018_workload_receipts.sql`. Use the same numeric scan run in the export and the destination. The source insert stores the inventory and the binding in one transaction.

~~~sh
set -o pipefail
dumbest-security export-keepass-source DB KEYS domain.synthetic vault-review 41 |
  ds-pg-store put-keepass-source /ABS/SOCKET_DIR 55436 postgres 96

printf '%s\n' '{"schema_version":1}' |
  ds-pg-store review-keepass-workloads /ABS/SOCKET_DIR 55436 postgres 96 |
  dumbest-security from-keepass-workload-review report
~~~

The broker requires the exact portable scan and validates both file positions. A different scan, a conflicting binding or an inventory without a destination binding causes refusal. Identical retries succeed. The review uses the destination's reference cutoff and retains the producer's capture positions. The same operations work with the checked private TLS broker. [Review dates and replay](vault-snapshots.md#review-the-declared-consumers-of-a-recorded-keepass-inventory)

## Synthetic KeePass comparisons

Apply migration `0012_keepass_comparison.sql` after `0003_coverage.sql` in the disposable database. `put-keepass-comparison` accepts the [redacted comparison](vault-snapshots.md#compare-two-synthetic-keepass-captures) of up to 128 KiB from an anonymous pipe. The broker validates it before starting the PostgreSQL protocol. The dedicated role can select and insert comparisons. Identical retries succeed and the broker refuses conflicting writes. `list-keepass-comparisons` returns the capture times and entry counts for up to 100 comparisons in numerical run order. Supply `next_after` to continue.

The same archive also accepts [version 2 comparisons from recorded scans](vault-snapshots.md#compare-keepass-inventories-from-recorded-scans). The portable record retains the producer's capture sequences and file occurrence positions. The broker validates the projection and archives it as supplied. The file version checks take place on the source host before export.

```sh
set -o pipefail
cat fixtures/keepass-comparison-v1.json |
  ds-pg-store put-keepass-comparison /ABS/SOCKET_DIR 55436 postgres 97
ds-pg-store list-keepass-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-keepass-comparison /ABS/SOCKET_DIR 55436 postgres 97 |
  dumbest-security from-keepass-comparison lineage later.entry.01 --as-of 2026-03-03T00:00:00Z
```

## Archive KeePass workload comparisons

Apply `0035_keepass_workload_comparison.sql` after `0003_coverage.sql` in the disposable database. Use `put-keepass-workload-comparison` with the [combined portable record](vault-snapshots.md#compare-declared-keepass-workloads). This checks the recorded inventory endpoints and validates both receipt projections before opening the connection. The broker archives the producer's evidence using a dedicated table with SELECT and INSERT access.

Use `get-keepass-workload-comparison` on an anonymous pipe with `from-keepass-workload-comparison` or the desktop. `list-keepass-workload-comparisons` returns the producer's receipt cutoffs, file positions and entry match count for up to 16 reports. Supply `next_after` to continue. The archive has its own run IDs and can be reopened without importing the original scans into the destination.

### Replay a KeePass workload comparison from its sources

For catalog-checked replay, use the [inventory comparison migration](#synthetic-keepass-comparisons) and the [scan, inventory binding and receipt migrations](#review-workloads-for-bound-keepass-inventories) in the same disposable database. Store both source scans and bind their KeePass inventories before building the workload archive. Build the reviews in that database so the receipt numbers and cutoffs refer to its journal.

```sh
printf '%s\n' '{"schema_version":1,"inventory_comparison":"96","earlier":"41","later":"42"}' |
  ds-pg-store replay-keepass-workload-comparison "$socket_dir" "$port" "$database" 97 |
  dumbest-security from-keepass-workload-comparison
```

The request uses the destination report IDs. The broker reads these records and reconstructs the reviews in one repeatable-read transaction. It requires both inventory bindings and exact agreement with the archived comparison at both reference cutoffs. The pipe carries the same redacted comparison accepted by the CLI and desktop. [SQLCipher replay](vault-snapshots.md#replay-against-the-saved-keepass-evidence)

## Synthetic Kubernetes reference reports

Apply migration `0013_kubernetes.sql` after `0003_coverage.sql` in the dedicated synthetic database. The collection accepts the same [redacted declarations](reference-governance.md#open-the-kubernetes-report-in-the-desktop-explorer) as the encrypted local catalog, up to 64 KiB. Only a typed report read from anonymous stdin reaches the PostgreSQL protocol. The dedicated role has SELECT and INSERT access.

```sh
set -o pipefail
cat fixtures/kubernetes-references-v1.yaml |
  dumbest-security synthetic-kubernetes 2026-03-01T00:00:00Z snapshot |
  ds-pg-store put-kubernetes /ABS/SOCKET_DIR 55436 postgres 98
ds-pg-store list-kubernetes /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-kubernetes /ABS/SOCKET_DIR 55436 postgres 98 |
  dumbest-security from-kubernetes-snapshot impact asset.1
```

An identical retry returns the original report. A different report for the same numeric run ID is refused. Listings return up to 100 summaries in numeric order. Pass the returned `next_after` value to `list-kubernetes` as its last argument. The broker revalidates canonical reports on read, including the lookahead row when listing. It requires an anonymous output pipe for `get-kubernetes`. The native desktop accepts that same pipe with `--kubernetes-snapshot`.

The same archive accepts the [version 6 registry credential observations](reference-governance.md#trace-registry-credentials-to-image-pull-workloads). Reopen them with `from-kubernetes-snapshot references` to see the Secret's source occurrence, evidence status and declared image-pull consumers.

Version 7 adds [ServiceAccount pull provenance](reference-governance.md#trace-image-pull-secrets-through-serviceaccounts) to the same snapshot collection. Version 8 comparisons preserve that evidence in the paired archive.

Version 8 snapshots also carry the selected keys for literal volume subpaths and unresolved mount expressions. The bound archive retains the source file occurrences. Version 9 comparisons preserve those references and can replay them alongside the earlier snapshot evidence.

Version 9 snapshots record the ordinal of the certificate field in a Kubernetes TLS Secret. Version 10 comparisons preserve the field across captures. The same bound archive and migrations accept these snapshots. Offline replay can follow certificate impact through consumers of the recorded field while retaining the other key consumers in the Secret's impact.

### Bind a Kubernetes report to an archived capture

Apply `0054_bound_kubernetes.sql` as owner after the [scan migrations](#optional-synthetic-scan-projection). Select a report with file attributions that was saved in the originating synthetic SQLCipher catalog. Import its source scan and use the same PostgreSQL scan number in the export.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic SCAN |
  ds-pg-store put-scan "$socket_dir" "$port" "$database" 72
dumbest-security export-kubernetes-source DB KEYS domain.synthetic REPORT 72 |
  ds-pg-store put-bound-kubernetes "$socket_dir" "$port" "$database" 98
ds-pg-store get-bound-kubernetes "$socket_dir" "$port" "$database" 98 |
  dumbest-security from-kubernetes-snapshot references
```

The export verifies the capture receipt and its tracked positions in one local transaction. The broker binds the report to the complete portable scan, including the original profile order. It commits the report and its foreign key together. Identical retries succeed. A different report or binding under the same report number is refused.

The broker rechecks the stored scan, its coverage summary and the linked report in one read. Pipe the reopened report to the native desktop with `--kubernetes-snapshot` or to the offline CLI for lineage and impact queries. The archive retains the producer's occurrence numbers for workloads, Secrets and ServiceAccounts. It carries no path or material used to verify file versions. Use a trusted synthetic producer.

## Synthetic Kubernetes comparisons

Apply migration `0014_kubernetes_comparison.sql` after `0003_coverage.sql` in the dedicated synthetic database. This creates a separate collection for the [paired report](reference-governance.md#compare-two-synthetic-kubernetes-captures), with SELECT and INSERT access for the restricted role. The broker validates anonymous stdin before starting the database protocol and requires an anonymous output pipe to retrieve a report. A listing uses numeric order and verifies the row after the last result before returning a continuation cursor.

```sh
set -o pipefail
cat fixtures/kubernetes-comparison-v1.json |
  ds-pg-store put-kubernetes-comparison /ABS/SOCKET_DIR 55436 postgres 99
ds-pg-store list-kubernetes-comparisons /ABS/SOCKET_DIR 55436 postgres
ds-pg-store get-kubernetes-comparison /ABS/SOCKET_DIR 55436 postgres 99 |
  dumbest-security from-kubernetes-comparison changes
```

The same archive accepts recorded pairs with version 5 endpoints and version 6 exact certificate matches. The offline CLI and desktop use the saved evidence to show changes in certificate contents, validity and the Ingress declarations for each capture. [Recorded Kubernetes comparisons](reference-governance.md#compare-recorded-kubernetes-captures)

Version 7 preserves version 6 endpoints with registry credential evidence alongside any exact TLS certificate matches. The offline `changes` query derives the registry evidence and image-pull consumer changes from the archived endpoints.

### Bind Kubernetes comparisons to archived captures

Apply `0053_bound_kubernetes_comparison.sql` after `0003_coverage.sql` and `0004_scan.sql` in the dedicated synthetic database. Assign distinct PostgreSQL run numbers to the original scans and import both before transferring the saved comparison.

```sh
set -o pipefail
dumbest-security snapshot DB KEYS domain.synthetic EARLIER_RUN |
  ds-pg-store put-scan "$socket_dir" "$port" "$database" 72
dumbest-security snapshot DB KEYS domain.synthetic LATER_RUN |
  ds-pg-store put-scan "$socket_dir" "$port" "$database" 41
dumbest-security export-kubernetes-comparison-source DB KEYS domain.synthetic REPORT 72 41 |
  ds-pg-store put-bound-kubernetes-comparison "$socket_dir" "$port" "$database" 99
ds-pg-store get-bound-kubernetes-comparison "$socket_dir" "$port" "$database" 99 |
  dumbest-security from-kubernetes-comparison changes
```

The importer compares the complete portable scans, including the saved profiles in original ordinal order. The producer's capture sequence and its completion time establish chronology. Destination run numbers identify the bound rows and can be assigned in either numeric order. The original source slots and certificate matches remain part of the comparison. The operator selects one trusted producer for the archived records.

The bound archive commits the comparison and both foreign keys together. An identical retry succeeds and a different binding under the same report number is refused. Reopening checks both scan projections and coverage summaries against the canonical archive in one statement. The result feeds the existing CLI and desktop comparison readers. The bound collection has its own report numbers and the existing standalone Kubernetes archive continues to open previously transferred reports.

## Contract and trust boundary

- `ds-pg-store put SOCKET_DIR PORT DATABASE RUN_NUMBER` consumes a single coverage JSON object on an anonymous stdin pipe, such as the output of the CLI coverage command. `get` with the same arguments returns the typed aggregate. There is no host argument. The port selects a Unix socket filename. IDs are decimal 1 through 4294967295. Retrying an identical record succeeds. Conflicting writes fail.
- Run only with trusted same-UID processes and a trusted PostgreSQL installation. Startup checks unprivileged single-threaded execution, descriptor hygiene and local mounts. A command with a request body checks for a readable anonymous stdin pipe before choosing the peer. Seccomp restricts socket creation to Unix during setup. The owner-only socket is pinned beneath an owner-only directory and the worker checks the peer UID. Before reading the request, the final policy blocks new connections, opens, descriptor passing and process creation. Socket sends require empty destination arguments and omit TCP Fast Open. The process has an address space cap and a 15-second alarm.
- The worker reads the request through the bounded descriptor reader and clears its original byte buffer when finished with it. It validates and reserializes the closed-field input before starting the database protocol, checks the fixed role, privileges and Unix-only server configuration and uses parameterized statements. No DSN, DNS, authentication secret, remote configuration, dynamic SQL, automatic retry or fallback is supported. Input rejection emits a fixed diagnostic. See the [synthetic test](../crates/pg-store/tests/broker.rs).
- The caller must authorize the selected projection and output channel. Counts can themselves encode information. Same-UID compromise, a malicious server, unrelated grants, inherited output forwarding, crash recovery and database administration are outside these tests. The peer check alone cannot establish server provenance or verify pg_hba.conf. The SQL privilege check covers role attributes, membership and the target table and schema. Verify the entire deployment independently before expanding use.
- The default build accepts a private Unix socket. The [private TCP preview](#private-tcp-preview) has a separate build feature and command. Public endpoints are unsupported.

The Unix input and connected-stream test exercises an anonymous socket pair and a synthetic request pipe.

```sh
cargo test --offline --locked -p ds-pg-store --test unix_input
```

## Experimental TLS tests

The `private-tls-synthetic` feature exercises PostgreSQL negotiation over in-memory streams. The client verifies the certificate chain and configured name using one explicitly supplied CA. It requires TLS and SCRAM-SHA-256-PLUS with the server certificate bound to authentication. The test server exercises certificate and authentication failures and a successful query. The certificate binding supports ECDSA and RSA PKCS#1 signatures with SHA-256, SHA-384 or SHA-512. Other leaf signature algorithms are refused.

```sh
cargo test --offline --locked -p ds-pg-store --features private-tls-synthetic --test private_tls
```

The TLS module accepts a stream prepared by the private TCP worker. The [live TLS test](#exercise-live-postgresql-tls-in-disposable-networks) supplies the confined stream within disposable namespaces.

### Synthetic kernel check for a fixed destination

The `postgres-connect-synthetic` feature in `ds-isolation` exercises the connection guard with two disposable Unix listeners and a third unreachable peer. The process pins its selected socket and puts the address in a read-only anonymous mapping sealed with Linux `mseal`. The first Seccomp filter admits `connect` on exactly the prepared descriptor, address pointer and length. It denies alternate destinations, descriptor creation and sends that could initiate TCP Fast Open. The worker installs Landlock and a final filter after the connection attempt. The final filter denies `connect` even with the original arguments. The kernel retains the sealed address page until worker exit.

```sh
cargo test --offline --locked -p ds-isolation --features postgres-connect-synthetic --test postgres_connect
```

This experiment requires a Linux kernel with `mseal`, Landlock and libseccomp. The Unix check is separate from the installed broker CLI.

#### Verify IPv4 loopback in an isolated namespace

With `DS_PG_TCP_NAMESPACE_TEST=1`, the same test starts a disposable user and network namespace with only `lo`. A supervisor raises and lowers `lo` inside the namespace. The connection worker starts without capabilities. It binds its only TCP socket to the loopback interface index and checks the binding, seals one `127.0.0.1` address and port, and installs the connection filter. Before the attempt, Landlock denies filesystem access and restricts TCP connection to the selected port and denies TCP bind. A final Seccomp filter removes the ability to connect after either outcome.

```sh
DS_PG_TCP_NAMESPACE_TEST=1 cargo test --offline --locked \
  -p ds-isolation --features postgres-connect-synthetic --test postgres_connect
```

The selected listener receives a fixed test message. An alternate listener on `127.0.0.2` with the same port remains idle. The test checks rejected socket creation, descriptor duplication, interface changes, address substitution, TCP Fast Open and retries. It lowers `lo` after a separate worker has sealed its endpoint and checks for a reachability error and an empty connection queue. Startup also refuses an already-down interface. The TCP check requires user network namespaces and Landlock ABI 4 or newer. The test uses a synthetic TCP listener.

#### Verify isolated IPv4 private routes

With `DS_PG_PRIVATE_ROUTE_TEST=1`, two disposable network namespaces connect through two virtual Ethernet pairs. One uses RFC 1918 addresses and the other uses addresses from `100.64.0.0/10`. The test requires a preloaded `veth` driver and the local `ip` and `unshare` utilities. Only the fixture supervisors create links and change routes.

```sh
DS_PG_PRIVATE_ROUTE_TEST=1 cargo test --offline --locked \
  -p ds-isolation --features postgres-connect-synthetic --test postgres_connect
```

The worker checks the selected interface and its primary IPv4 source address, then binds the source and interface on one TCP socket. A bounded read-only routing lookup checks the source, destination, interface, protocol and ports and requires a direct unicast result. The socket uses `SO_DONTROUTE` and the same sealed-address and one-connection guards as loopback. A new worker refuses an alternate-interface or gateway route. When the fixture changes the route after sealing, the existing worker still reaches the peer directly on the authorized interface. Neighbor resolution and control connections verify that an unrestricted client can use the alternate interface or gateway introduced by the test. The fixtures exercise IPv4 virtual Ethernet. Real LAN and Tailscale deployments require separate validation.

#### Exercise live PostgreSQL TLS in disposable networks

The `private-tcp-synthetic` feature runs a separate integration harness. With `DS_PG_TCP_NAMESPACE_TEST=1`, it provisions PostgreSQL in a disposable user and network namespace, enables TLS on `127.0.0.1` and creates a restricted coverage role. With `DS_PG_PRIVATE_ROUTE_TEST=1`, it repeats the same cases across two namespaces. The LAN fixture uses RFC 1918 addresses on virtual Ethernet. The overlay fixture uses `100.64.0.0/10` addresses on point-to-point TUN interfaces with `/32` host routes. It transports the fixture's IPv4 packets over an anonymous Unix datagram pair. These checks require the preloaded `veth` and `tun` drivers and access to `/dev/net/tun` inside the fixture. The server listens on the selected address and PostgreSQL checks the client address against a single host entry. An unprivileged worker receives the local CA, synthetic password and optional coverage summary through a bounded anonymous pipe. It binds one TCP socket to the selected interface and confines the destination and port before opening the connection. The TLS verification name is used directly for certificate checks.

```sh
DS_PG_BIN=/ABS/TRUSTED/PG/BIN DS_PG_TCP_NAMESPACE_TEST=1 DS_PG_PRIVATE_ROUTE_TEST=1 \
  cargo test --offline --locked -p ds-pg-store \
  --features private-tcp-synthetic --test private_tcp
```

During setup, Seccomp permits creation of the event poller and its wake descriptor and an exact duplicate operation for the poller. The connection descriptor itself cannot be duplicated. After the connection attempt, Seccomp revokes socket, connection and reactor creation before TLS or PostgreSQL exchanges begin. A read-only check of the stream flags supports registration with the current-thread reactor. The TLS client requires SCRAM-SHA-256-PLUS. The worker verifies the TLS session and both observed IPv4 addresses and shares the Unix broker's database-role checks, relation lock, coverage table checks and typed row operations. The harness verifies a successful write, identical retry and fresh read. It refuses conflicting or malformed coverage, an untrusted CA, a wrong certificate name and a wrong password. Additional privileges and a coverage column default cause refusal until the fixture restores the expected contract. The supervisors stop and remove the isolated test clusters.

The harness also invokes the `ds-pg-store private-tcp` executable on all three fixtures. It runs the scan storage contract shared with SQLCipher and the Unix broker, including concurrent identical and competing writes. The TUN fixture also checks that a lineage report can be reloaded and that a missing foreign key causes refusal. A separate loopback listener checks that a truncated frame, an invalid projection and missing pipe I/O are refused before a TCP connection. Tailscale itself, real LAN deployments and production credential provisioning remain pending.

Each fixture exercises [verified Java TLS archive replay](#store-java-tls-workload-comparisons) using bound inventories and the stored X.509 comparison. Provide `DS_PG_SCAN_BIN` to prepare a synthetic file rename on disk with SQLCipher and replay its [file history](#review-a-file-history-from-archived-observations) and [workload continuity](#review-workload-continuity-with-a-bound-file-object) through the same broker. The test checks pinned observation, identity and declared-format cutoffs after a later observation import and withdrawals of format evidence and identity. It also checks refusal when the role has UPDATE privileges on the object source relation and successful replay after those privileges are revoked.

## Private TCP preview

Build the optional `private-tcp-preview` feature on validated Linux x86-64. The command accepts either the exact loopback pair `127.0.0.1` and `127.0.0.1` on `lo`, or a directly connected private IPv4 source and peer selected on the same named interface. The server name is used for certificate verification. Source and peer addresses remain explicit IP literals.

```sh
cargo build --offline --locked --release -p ds-pg-store --features private-tcp-preview
```

```text
ds-pg-store private-tcp COMMAND SOURCE_IPV4 DESTINATION_IPV4 PORT INTERFACE TLS_NAME DATABASE [RUN]
```

Use the same commands and run numbers as the Unix broker. The launcher supplies one framed request on an anonymous stdin pipe, captures the reply on an anonymous stdout pipe, and captures stderr on an anonymous pipe or redirects it to `/dev/null`. The launcher can use `ds_pg_store::private_frame::write` to pass one DER CA certificate, the PostgreSQL role password and the typed projection. Commands that take no input use an empty projection. The launcher closes stdin after writing. Keep the CA, password and projection in the controlled launcher. The broker reads these fields from the pipe after setting process limits, disabling dumps and applying the destination guard. TLS and database libraries can hold temporary copies of authentication material.

The version 1 frame starts with the eight bytes `DSPGTCP\x01`, then the big-endian lengths of the CA (`u32`), password (`u16`) and projection (`u32`). Exactly those three fields follow in that order. The CA and password limits are 16 KiB and 1 KiB. The command enforces the projection limit and schema before connecting. The broker refuses trailing bytes and emits the same fixed diagnostic as the Unix command. The worker applies the final connection filter before starting TLS and uses the same database checks and transactions as the Unix worker.

Frame and bundle readers reserve their bounded buffers with fallible allocation. If the worker's address space is exhausted, they refuse the request and discard owned password and projection buffers. The standalone input harness checks this behavior under a 64 MiB process limit.

### Submit an offline scan with a local credential bundle

Use the same `private-tcp-preview` build and an explicitly selected absolute bundle directory on local storage. The broker command `private-tcp-files` accepts the same operation and endpoint arguments as `private-tcp`, preceded by the bundle directory. The directory must belong to the running user and have mode `0500` or `0700`. Its files `ca.der` and `password` must belong to that user, have mode `0400` or `0600` and each be a regular file with one link. Supply the trusted CA in DER and the exact database password bytes. A trailing newline in `password` is part of the password.

The coordinator waits for the upstream scanner's pipe to become readable. It then starts two separate workers from the same executable. The offline worker verifies the launcher, pins the bundle and both files, seals file access, and reads only those files and anonymous stdin. It writes the frame through an internal anonymous pipe to the destination-confined broker. The broker alone connects and replies. The scanner can finish its traversal before the 15-second broker and frame producer deadlines start. With this mode the caller sends only the portable projection on stdin. The database password stays out of command arguments, environment variables and the response stream.

The offline worker validates and closes the bundle files before reading the projection. Its projection buffer grows with the bytes received, up to the operation limit plus one byte for overflow detection. It writes the frame only after EOF. A failed allocation, read or size check clears the previously read password and projection bytes.

```sh
set -o pipefail
dumbest-security scan --snapshot fixtures/graph-v1.json |
  ds-pg-store private-tcp-files "$AUTH_DIR" put-scan \
    127.0.0.1 127.0.0.1 55436 lo pg-live.synthetic.invalid postgres 57 |
  cat

printf '' |
  ds-pg-store private-tcp-files "$AUTH_DIR" get-scan \
    127.0.0.1 127.0.0.1 55436 lo pg-live.synthetic.invalid postgres 57 |
  dumbest-security from-snapshot catalog
```

Both stdin and stdout of the broker command must be anonymous pipes. A read or list needs an empty pipe. The scanner can exit 2 after emitting a valid partial snapshot. A successful broker receipt means that snapshot was saved with partial coverage. A failed scan with no snapshot produces no stored scan. Set `DS_PG_SCAN_BIN` to the absolute path of an offline-built `dumbest-security` executable to include this pipeline in the live test. The tests provision synthetic credentials in isolated test directories.

## Reading a projection

The broker applies an empty Landlock filesystem ruleset after selecting its Unix peer. The standalone `from-snapshot` command requires an anonymous stdin pipe. Before reading any projection bytes it installs resource limits, an empty Landlock filesystem ruleset and a second Seccomp filter. Reads are limited to stdin, writes to stdout and stderr. The allocator can request private non-executable anonymous mappings. The filter denies file opens, new descriptors, file-backed mappings, network and process creation. A stalled producer can cause the reader to time out. Treat missing output or a failed process as an incomplete query. The policy cannot prevent a trusted launcher from forwarding output.

## Privilege checks and shared contract

The worker checks the requested database, session role, search path and replication mode. It requires the origin replication role so PostgreSQL runs the ordinary constraint triggers. It refuses database CREATE or TEMPORARY, schema creation or delegated usage, write privileges beyond INSERT, column-level UPDATE or REFERENCES, delegated read or insert rights and MAINTAIN on the selected tables. The disposable test cluster removes PUBLIC's default temporary-table privilege on its dedicated database. The application never changes grants. A normal installation with default privileges may refuse the connection.

The worker validates the table contract and performs the operation in the same Read Committed transaction. A retry can read the winning committed record after an insert conflict. The relation locks conflict with concurrent changes to the checked triggers and constraints, and allow concurrent writers of other runs. A conflicting lock can cause refusal after the 1.5-second lock timeout. The worker requires two-column, persistent ordinary tables, a nondeferrable primary key on each run ID, and validated foreign keys with active enforcement triggers for scans and declarations. It rejects views, partitions, inheritance, row-level security, rules, user triggers and defaults on the two data columns. Reads apply size limits in the SQL query and validate the returned projection again in Rust. These checks cover the relations used by the operation. Use a trusted, dedicated database and keep administrative changes outside active use.

The [shared Rust cases](../crates/storage/tests/common/projection.rs) compare coverage, allowed projections, reconstructed graphs and missing-coverage flags on empty, partial and multi-page synthetic sets. Both backends exercise sequential retries, concurrent identical writes and concurrent conflicting writes. The SQLite test reopens the encrypted database. The broker test also checks a conflicting relation lock, invalid constraints, extra grants and pagination across 100 runs. The shared contract covers filename metadata.
