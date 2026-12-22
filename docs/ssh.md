# Synthetic OpenSSH public-key inventory

The OpenSSH adapter in `ds-pki` reads synthetic public-key records from an anonymous pipe or explicitly selected regular local files. It groups identical decoded public blobs within the supplied capture or capture pair. Each group has one report-local asset and version. Every input record has its own occurrence, even if it repeats an earlier public blob with a different comment or options field.

```sh
cat fixtures/ssh-public-v1.txt |
  dumbest-security synthetic-ssh 2026-03-01T00:00:00Z public inventory
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z public \
  fixtures/ssh-public-v1.txt identity entry.00
```

`inventory` returns the input kind, count of distinct public blobs and per-entry algorithm and options-presence flag. Entries start at `entry.00`. Other local queries include `catalog`, `identity` and `lineage`. The example has one public asset and two occurrences. Results omit paths, options, comments, application strings, public material and fingerprints. Asset IDs derive from input order and apply only to that batch.

For format evidence in a directory or mixed batch, the [sealed format detector](file-profiles.md#openssh-public-key-text) uses the same key decoder on samples of up to 8 KiB. It recognizes key-first records, records with supported option prefixes and `known_hosts` syntax. The format report adds only a format label and sample position. Use the SSH inventory when you need per-record public-key observations and equality within an input.

The [client configuration detector](file-profiles.md#recognize-openssh-client-configuration) records configuration syntax and references declared through identity-file and certificate-file options. Those observations can be queried against declared workloads after the configuration file is captured and verified.

## Link client configuration to selected files

The sealed projection compares literal `IdentityFile`, `CertificateFile`, `UserKnownHostsFile` and `GlobalKnownHostsFile` references against the files supplied after `--`. An explicit `--base ABS_DIR` supplies the lexical base for relative paths. Each result contains a role, a status and a numeric sample position when a file matches. Absolute paths can match a selected file directly. Expansion syntax, glob patterns and parent traversals stay deferred. The `none` setting appears as a disabled entry. `Include` contributes a deferred declaration count to its block.

```sh
set -o pipefail
dumbest-security synthetic-ssh-config-lineage OBSERVED_AT --base ABS_SCOPE \
  ABS_CONFIG -- ABS_IDENTITY ABS_KNOWN_HOSTS |
  dumbest-security from-format-lineage ssh-config-coverage
```

The report keeps the global block and each subsequent `Host` or `Match` block in source order. The graph uses numeric workload IDs for those declaration blocks. A selected file in several roles within one block has one declared edge and keeps each role in coverage. Host selectors, match expressions, file paths and commands stay inside the worker. Block numbers describe static declarations. Effective OpenSSH settings and runtime use require separate evidence.

### Bind OpenSSH file references to a saved capture

Capture a synthetic scope with `scan --record-move-evidence --save`. Supply the configuration first and identify the remaining selected files by their original occurrence positions. The recorded worker verifies all selected file versions before reading them. The portable result carries the original capture and positions in producer order.

```sh
set -o pipefail
dumbest-security observe-occurrence-ssh-config-lineage DB KEYS domain.synthetic SCAN \
  OBSERVED_AT --base ABS_SCOPE -- occ.00000 ABS_CONFIG occ.00001 ABS_IDENTITY |
  dumbest-security from-format-lineage impact sample.01
```

The version 19 unbound and version 20 recorded projections accept up to 128 file declarations within the existing format-read budgets. Archive the base format using `from-format-lineage snapshot` and `put-format`, then attach the projection under the same report ID with `put-format-lineage`. The [existing source transfer](postgres.md#bind-recorded-format-lineage-to-a-scan) binds the saved report to the exact scan in the PostgreSQL broker. Open the archived projection with `dumbest-security-desktop --format-lineage` to inspect the coverage and select a recorded file.

A selected `CertificateFile` can carry the [`ssh-certificates` format observation](file-profiles.md#recognize-openssh-certificates-by-contents). The impact query follows declared references from that file to its configuration blocks. The format observation describes the file structure, and the graph records potential impact from the declarations.

### Review declared consumers of OpenSSH client files

Archive the recorded configuration and attach the [workload references](catalog.md#store-portable-workload-references) for its source scan. The review shows each selected file's format alongside its original occurrence, declaration block and roles. An `IdentityFile` declaration can point to an [encrypted OpenSSH key](file-profiles.md#recognize-openssh-private-key-files) or to a file with other format evidence. Each selected file keeps its own workload declarations.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"references_through":1}' |
  dumbest-security review-ssh-config-workloads DB KEYS domain.synthetic CONFIG_REPORT --snapshot |
  dumbest-security from-ssh-config-workload-review report
```

Pipe the same snapshot to `from-ssh-config-workload-review impact sample.01` to trace the selected file. Impact can reach workloads that directly reference the file and workloads that reference the configuration which declared it. These are possible paths based on static declarations. The report retains disabled, deferred and unselected settings and preserves the effective date, knowledge date and workload receipt cutoff. Open the same snapshot with `dumbest-security-desktop --ssh-config-workload-review`. [PostgreSQL replay](postgres.md#review-workloads-for-bound-openssh-configuration)

### Trace known-hosts keys to client configuration blocks

Save the recorded configuration projection and a [recorded `known-hosts` inventory](#inventory-public-keys-at-recorded-file-occurrences) from the same synthetic scan. Query both archives from one encrypted catalog. The catalog reads the two reports in one transaction and checks that both refer to the same tracked capture.

```sh
dumbest-security review-ssh-config-known-hosts DB KEYS domain.synthetic CONFIG_REPORT KEY_REPORT report

set -o pipefail
dumbest-security review-ssh-config-known-hosts DB KEYS domain.synthetic CONFIG_REPORT KEY_REPORT snapshot |
  dumbest-security from-ssh-config-known-hosts impact key.00
```

The report keeps the `UserKnownHostsFile` and `GlobalKnownHostsFile` declarations in their original blocks. Each selected file shows whether the supplied inventory covers its recorded occurrence. Entries retain their file position, line, algorithm and marker. Key equality stays local to the supplied inventory. In the graph, file membership reflects the observed entry, and the block's reference to the file carries declared confidence. Each edge becomes visible from its own observation time. Host matching, effective settings and trust decisions require separate evidence.

Send the snapshot to `dumbest-security-desktop --ssh-config-known-hosts` over an anonymous pipe to open file and key lineage. The [PostgreSQL replay](postgres.md#trace-known-hosts-keys-to-recorded-client-configuration) produces the same portable report. The sealed reader validates the paired records and relies on the exporting catalog for provenance. Both replays use archived observations after a source file changes.

### Trace certificates to client configuration blocks

Archive the [recorded client configuration](#bind-openssh-file-references-to-a-saved-capture) and a [recorded certificate inventory](#inventory-synthetic-openssh-certificates) from the same synthetic scan.

```sh
dumbest-security review-ssh-config-certificates DB KEYS domain.synthetic CONFIG_REPORT CERTIFICATE_REPORT report

set -o pipefail
dumbest-security review-ssh-config-certificates DB KEYS domain.synthetic CONFIG_REPORT CERTIFICATE_REPORT snapshot |
  dumbest-security from-ssh-config-certificates impact certificate.00
```

The review follows each `CertificateFile` declaration to its selected file ordinal in that capture. It shows which selected files have a certificate observation and retains unselected, deferred and disabled declarations. Certificate entries retain their line, algorithm, type and declared validity. From a certificate asset, impact can reach declaring blocks through its recorded entries. Each edge becomes visible from its observation time. The block's declaration carries declared confidence, and its impact remains possible. Effective settings, signature verification and authentication require separate evidence.

Open the version 2 review over an anonymous pipe with `dumbest-security-desktop --ssh-config-certificates`. SQLCipher and the [PostgreSQL replay](postgres.md#trace-certificates-to-recorded-client-configuration) use archived observations after a source file changes.

Rust SDK callers read the inventory time through `Report::inventory_observed_at()`. JSON uses `known_hosts_observed_at` for known hosts, `certificates_observed_at` for certificates and `authorized_keys_observed_at` for authorized keys.

## Trace authorized-key files to server configuration

The sealed projection recognizes supported OpenSSH server fragments, including `AuthorizedKeysFile` with several file arguments. Absolute paths can match selected files directly. For relative paths, supply the synthetic account home as `--base ABS_HOME`. Token expansions such as `%h`, wildcard patterns, parent traversals and includes remain deferred. The `none` setting gives a disabled declaration. The report keeps the global and `Match` blocks in their original order.

Use the [recorded configuration command](#bind-openssh-file-references-to-a-saved-capture) to select the configuration and its candidate files. Archive the version 58 lineage with `put-format` and `put-format-lineage`. Save an `authorized-keys` inventory from that same tracked scan with `observe-occurrence-ssh` and `put-ssh`.

```sh
set -o pipefail
dumbest-security review-ssh-config-authorized-keys DB KEYS domain.synthetic CONFIG_REPORT KEYS_REPORT snapshot |
  dumbest-security from-ssh-config-authorized-keys impact entry.00
```

The review binds the configuration and the key inventory by capture and file occurrence. Each entry retains its original line, key algorithm, options-presence flag and report-local key identity. The graph follows the file that contains the entry and the blocks that declare that file. Effective settings, account matching and login decisions require separate evidence. Use `dumbest-security-desktop --ssh-config-authorized-keys` to open the saved review. [PostgreSQL replay](postgres.md#trace-authorized-keys-to-recorded-server-configuration)

### Compare authorized keys and declarations across captures

Archive the server configuration from each of two tracked scans. Use `compare-occurrence-ssh ... authorized-keys snapshot` to inventory the selected key files in both scans together and store the result with `put-ssh`. The comparison checks the configurations against the two ordered source scans of that pair.

```sh
set -o pipefail
dumbest-security compare-ssh-config-authorized-keys DB KEYS domain.synthetic \
  EARLIER_CONFIG LATER_CONFIG SSH_PAIR snapshot |
  dumbest-security from-ssh-config-authorized-keys-comparison report
```

Each key uses a single report-local identity based on exact public-key encoding. Both sides show how often the key was observed, how many entries appeared in files named by `AuthorizedKeysFile`, and which blocks named those files. Option counts indicate whether an entry supplied options. Each graph edge is available from the observation time of its declaration or entry. Use `impact key.00 --as-of RFC3339` to review the paths known at a date, or `dumbest-security-desktop --ssh-config-authorized-keys-comparison` to open the version 2 snapshot. [PostgreSQL replay](postgres.md#compare-authorized-keys-and-server-declarations)

### Trace server certificate authorities and revoked keys

The recorded configuration command also binds absolute `TrustedUserCAKeys` and `RevokedKeys` paths to explicitly selected files. Relative paths, expansion syntax and includes remain deferred. The `none` setting gives a disabled declaration. Archive the recorded configuration with `put-format` and `put-format-lineage`. Complete samples use lineage version 60. Archive the selected public-key text files as a `public` inventory from the same tracked scan.

```sh
set -o pipefail
dumbest-security review-ssh-config-server-key-policy DB KEYS domain.synthetic CONFIG_REPORT KEYS_REPORT snapshot |
  dumbest-security from-ssh-config-server-key-policy impact entry.00
```

The version 4 review gives each file its declared role and observed format. A binary OpenSSH revocation list appears as `ssh-krl-header` when its header is recognized. Public-key entries in text files retain their original file and line. If the same key appears in both a CA file and a revocation list, its report-local identity connects to both declarations. The graph provides static evidence for review. Effective authentication policy and certificate validation require separate evidence. Use `dumbest-security-desktop --ssh-config-server-key-policy` to open the archived report. [PostgreSQL replay](postgres.md#trace-server-certificate-authorities-and-revoked-keys)

For a selected KRL above 8 KiB and up to 1 MiB, use `observe-occurrence-ssh-config-lineage ... --with-headers -- CONFIG_OCC CONFIG KRL_OCC KRL`. The catalog approves the complete tracked version, and the worker reads the 8 KiB prefix. The configuration is read in full within its own 8 KiB limit. A prefix is accepted only for a recognized KRL referenced by `RevokedKeys` in the supplied configuration. The recorded version 62 lineage retains the selected occurrence and the header-sample status. The server key policy review and desktop show that status beside the declaration.

## Accepted records

The `public` input kind accepts OpenSSH text key records. The `authorized-keys` kind also accepts a leading options field, including values with quoted spaces and escaped quotes. The adapter uses the field to locate the key and record that options were present. Evaluating options and identifying the server or account requires separate evidence.

Supported wire types are Ed25519, RSA, ECDSA on NIST P-256, P-384 and P-521, and the OpenSSH security-key types for Ed25519 and P-256. Security-key application strings participate in exact blob matching and stay internal. Algorithm names must agree inside and outside the blob. The decoder requires complete and canonical key data. It refuses certificates, private-key armor and unsupported algorithms.

An input is limited to 64 KiB of UTF-8 text, 64 key records and 8 KiB per line. Blank lines and lines beginning with `#` after ASCII indentation do not count as entries. A malformed record or exceeded limit causes refusal of the input. File mode applies the [pinned reader and descriptor restrictions](file-profiles.md#classify-one-synthetic-local-file) with the SSH adapter's 64 KiB limit. Pipe mode applies the existing sealed projection guard.

Exact matching establishes only equality of the supplied public-key blobs. Format parsing does not verify key strength, possession, revocation, hardware state, configuration policy, use or trust. The graph records partial coverage. Data stays in the disposable worker and the report stays in the selected output stream. Production inventory and key or host policy evaluation remain future work.

## Inventory synthetic OpenSSH certificates

Select the `certificates` input kind for complete key-first OpenSSH V01 certificate records. The sealed adapter groups exact wire certificates within one inventory. Copies with different comments share a certificate ID. Certificates issued for the same public key keep separate IDs when their wire bytes differ.

```sh
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z certificates \
  fixtures/ssh-certificates-v1.txt inventory

set -o pipefail
dumbest-security observe-occurrence-ssh DB KEYS domain.synthetic SCAN \
  OBSERVED_AT certificates snapshot -- OCC CERTIFICATE_FILE |
  dumbest-security put-ssh DB KEYS domain.synthetic CERTIFICATE_REPORT
dumbest-security get-ssh DB KEYS domain.synthetic CERTIFICATE_REPORT |
  dumbest-security from-ssh-snapshot inventory
```

The report includes the subject algorithm, user or host type, declared validity interval and recorded file and line positions. Validity boundaries use Unix seconds. A null `valid_before` represents the OpenSSH sentinel for an interval with no specified end. The declared interval starts at `valid_after` and ends before `valid_before`. Signature verification, issuer trust and authentication require separate evidence.

Version 7 inventories and version 8 recorded inventories fit the existing 8 KiB snapshot limit. Use `from-ssh-snapshot lineage certificate.00` to trace a certificate, or `dumbest-security-desktop --ssh-snapshot` over an anonymous pipe to open its occurrence and declared dates. The [SSH archive and source transfer](postgres.md#synthetic-ssh-inventories) also accept these snapshots. Paths, principals, key IDs, serials, signatures and certificate bytes stay in the sealed reader.

## Inventory synthetic known hosts

```sh
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z known-hosts \
  fixtures/ssh-known-hosts-v1.txt inventory
```

The `known-hosts` kind accepts a comma-separated ASCII host pattern list with optional wildcards, negation and bracketed address plus port. It also accepts a single `|1|` hashed form with a canonical 20-byte salt and 20-byte hash. Each record can carry `@cert-authority` or `@revoked`. The inventory reports the declared `host_role` and whether the record used the hashed form. Host patterns, ports, comments, salts, hashes and public blobs stay inside the worker. The worker checks syntax and groups exact public blobs. It performs no host lookup, pattern matching against a target, hash reversal, connection or trust evaluation. A revocation marker describes the supplied record, with the same partial coverage as the rest of the inventory.

Use `known-hosts` with `synthetic-ssh-between` for two captures. The same key can appear in both captures with different markers. Inspect `inventory` to see which marker each occurrence carried. The comparison groups exact keys across the supplied files and retains each capture's own observations.

## Save and reopen a redacted inventory

Use the `snapshot` query to export the observations for later use. The version 1 snapshot has a limit of 8 KiB. It records the observation time, input kind, and one record per entry with a local key number, a fixed algorithm label and an options-presence flag. The order of first appearance determines the key numbers. The snapshot decoder requires repeated key numbers to use the same algorithm. Key numbers have meaning within one report.

```sh
set -o pipefail
dumbest-security synthetic-ssh-file 2026-03-01T00:00:00Z public \
  fixtures/ssh-public-v1.txt snapshot |
  dumbest-security from-ssh-snapshot identity entry.00
```

For inspection in the desktop, send the same snapshot to `dumbest-security-desktop --ssh-snapshot` over an anonymous pipe in a trusted local Wayland session. The report can be saved through the [encrypted catalog](catalog.md#store-synthetic-ssh-inventories) or the [isolated PostgreSQL broker](postgres.md#synthetic-ssh-inventories). Both retain the batch-local equality evidence with partial coverage. Authentication and consumer relationships require separate evidence.

## Inventory public keys at recorded file occurrences

Save a metadata scan with `scan --record-move-evidence --save`. Select up to 16 recorded occurrences with their exact local paths. The selected files must use a single input kind. Set `OBSERVED_AT` to an RFC3339 instant at or after the saved scan's completion time. Match each occurrence ID to its file in the inventory from that scan.

```sh
set -o pipefail
dumbest-security observe-occurrence-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic SCAN \
  "$OBSERVED_AT" known-hosts snapshot -- \
  occ.00000 /ABS/SYNTHETIC-FIRST-FILE occ.00001 /ABS/SYNTHETIC-SECOND-FILE |
  dumbest-security put-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic SSH-REPORT
dumbest-security get-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic SSH-REPORT |
  dumbest-security from-ssh-snapshot inventory
```

The catalog checks the tracked location, object and file version for every supplied pair before the worker can read. The worker checks the approved versions before and after the batch read. Changed files, repeated selections, untracked locations and a file with no key records cause refusal. All selected files together must fit within 64 KiB and 64 records. The same 8 KiB per-line limit applies.

`inventory` shows the saved capture and each entry's file ordinal and one-based line number, including blank and comment lines in the count. Matching public keys share a version across the selected files. The graph preserves the separate occurrences and partial content coverage. The version 5 `snapshot` contains only the capture metadata and record locations alongside the redacted observations. Its capture sequence is local to the source catalog. Replay and both archives validate the snapshot structure and rely on a trusted producer for its source claims. The desktop's **SSH sources** view opens each entry's lineage from its file and line.

## Trace declared workloads from archived SSH keys

Save a recorded inventory from the preceding example. Use the same scan for the [workload declarations](catalog.md#store-portable-workload-references) and the SSH report. The query checks the recorded capture and tracked file positions in the encrypted catalog, then reads the immutable declaration batch at the selected cutoff.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-ssh-workloads /ABS/CATALOG /ABS/KEYS domain.synthetic SSH-REPORT
~~~

The request accepts **effective_at**, **known_at** and **references_through**. Both dates default to the SSH observation time. The effective date must be at or after the capture and the knowledge date must include the SSH observation. Each selected file shows its active declarations and counts declarations that ended, have yet to take effect or were recorded after the knowledge date. A workload can name several selected files containing the same key. Its number appears once per key group. Host markers remain attached to their individual entries. The result describes declared file references as potential impact. Authentication, runtime use and identity continuity require separate evidence.

Add **--snapshot** and send the output on an anonymous pipe to **dumbest-security from-ssh-workload-review** or **dumbest-security-desktop --ssh-workload-review**. The desktop opens the original key lineage from each numbered entry. Reopening the report uses archived evidence and the requested declaration cutoff. [PostgreSQL review](postgres.md#trace-workloads-from-recorded-ssh-inventories)

## Compare two synthetic captures

`synthetic-ssh-between` reads two explicitly selected local files in capture order. Supply the input kind used by both files, an observation time for each capture and the comparison time. The declared earlier time must precede the later time, and the later time can equal the comparison time. These times describe the supplied captures.

```sh
dumbest-security synthetic-ssh-between authorized-keys \
  2026-03-01T00:00:00Z /ABS/SYNTHETIC-EARLIER \
  2026-03-02T00:00:00Z /ABS/SYNTHETIC-LATER \
  2026-03-03T00:00:00Z comparison
```

Each file has its own 64 KiB and 64-record limit and can contain zero records. The sealed reader pins both files, checks both reads and closes both descriptors before parsing. Malformed records, repeated inodes, unsafe paths and inconsistent capture times cause refusal. Matching uses the decoded public blobs, so differences in comments and options leave a matching key in the same report-local group.

`comparison` lists distinct key groups observed in both captures, in the earlier capture only, and in the later capture only. `inventory` also labels each occurrence by capture. The graph gives each capture its own source, run and observation time. Matching occurrences share a version. Both runs have partial coverage. A key seen only once establishes presence in that supplied capture. Account changes, rotation, revocation and access require separate evidence.

Use the `snapshot` query for transport or persistence. A version 2 SSH snapshot stores one algorithm label per key group and an ordered array of pairs for each capture. Each pair contains the local key number and options-presence flag. The labels follow the order of first appearance across the two captures. This representation fits the existing 8 KiB limit at the full record budget. Versions 3 and 4 carry single and paired `known-hosts` observations, with one marker and hashed-form flag per occurrence in capture order. Both catalogs read versions 1 through 6. Use `from-ssh-snapshot comparison` to reopen the comparison, or send the report to `dumbest-security-desktop --ssh-snapshot` for a summary with capture dates and counts.

## Compare SSH keys across recorded file captures

Select occurrences from two `scan --record-move-evidence --save` runs in the same encrypted catalog. Put the earlier run and its occurrence pairs first. Give each side an observation timestamp at or after its scan completed. The observation times must be increasing and the comparison time must be at or after the second observation.

```sh
set -o pipefail
dumbest-security compare-occurrence-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic \
  EARLIER_RUN "$EARLIER_AT" LATER_RUN "$LATER_AT" "$COMPARED_AT" known-hosts snapshot -- \
  occ.00000 /ABS/SYNTHETIC-EARLIER-FILE -- occ.00001 /ABS/SYNTHETIC-LATER-FILE |
  dumbest-security put-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic SSH-PAIR
dumbest-security get-ssh /ABS/CATALOG /ABS/KEYS domain.synthetic SSH-PAIR |
  dumbest-security from-ssh-snapshot comparison
```

Each side accepts up to 16 files, 64 KiB and 64 records of the same input kind. Each selected file must still match its recorded version. A single normalized path can appear on both sides when the held file version matches both capture records. The protected reader pins that path once and keeps two logical occurrences. Duplicate selections within a side and different path aliases of the same inode cause refusal. For changed content, the earlier and later versions must still be readable at their respective recorded locations.

Use `comparison` for key groups observed on both sides or on one selected side. The recorded evidence lists the selected files and each entry's side, file ordinal and one-based line alongside its algorithm and any host marker. Empty files and files with only comments or blank lines retain their file positions with an empty list of lines. The shared groups come from exact public-key equality in the isolated worker. The two captures retain partial content coverage. A one-sided entry establishes an observation within the selection. Authentication, rotation, trust and use require separate evidence.

The version 6 snapshot records this comparison within the existing 8 KiB bound. `known-hosts` uses a compact role and hashed-form flag per entry, expanded on replay. The archives and viewers accept these reports from trusted producers. The desktop **SSH sources** view shows both captures and opens lineage for a selected entry. The **Overview** tab shows the comparison totals.

## Compare known-hosts keys and client declarations

Save one [recorded client configuration](#bind-openssh-file-references-to-a-saved-capture) for each side of the recorded `known-hosts` pair. Choose a comparison time that includes both configuration observations. The encrypted catalog validates the tracked positions and capture for every input in one read transaction.

```sh
dumbest-security compare-ssh-config-known-hosts DB KEYS domain.synthetic \
  EARLIER_CONFIG LATER_CONFIG SSH_PAIR report

set -o pipefail
dumbest-security compare-ssh-config-known-hosts DB KEYS domain.synthetic \
  EARLIER_CONFIG LATER_CONFIG SSH_PAIR snapshot |
  dumbest-security from-ssh-config-known-hosts-comparison impact key.00
```

Each key row shows how many entries were observed on each side, how many were in referenced files, the marker counts in those files and the declaring blocks. An inventoried file can have zero entries. The exact public-key groups come from the sealed paired observation. The configuration blocks keep their capture and position, so `workload.earlier.2` and `workload.later.2` denote independent declarations. The graph records possible impact from those declarations at their respective observation times.

Read the bounded version 1 comparison on an anonymous pipe with `from-ssh-config-known-hosts-comparison report` or `dumbest-security-desktop --ssh-config-known-hosts-comparison`. The two sides show their original file positions and line markers. Coverage remains limited to the supplied observations. The sealed viewer relies on the exporting catalog for provenance.

The [PostgreSQL workflow](postgres.md#compare-known-hosts-keys-and-client-declarations) binds both sides of the recorded pair to the same stored scans as the configurations. It produces the same portable comparison for the offline CLI and desktop.
