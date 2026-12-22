# Synthetic OpenPGP public-key inventory

The [GnuPG file lineage workflow](catalog.md#link-gnupg-keyring-and-trust-database-declarations-to-selected-files) traces public keyring and trust database declarations to explicitly selected files.

`synthetic-openpgp` inventories public-key packets from an anonymous pipe. `synthetic-openpgp-file` reads one explicitly selected regular local file. Both use a sealed offline worker and accept synthetic inputs only. They recognize binary OpenPGP packets, a single ASCII-armored public-key block and GnuPG Keybox copies by content.

```sh
set -o pipefail
cat fixtures/openpgp-public-v1.asc |
  dumbest-security synthetic-openpgp 2026-03-01T00:00:00Z inventory
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-public-v1.asc identity entry.00
```

The fixture has a version 4 Ed25519 primary packet and a Curve25519 ECDH subkey packet. The inventory returns input encoding, the distinct public key count and per-entry role, algorithm, packet position and declared creation time in Unix seconds. The command argument supplies the graph observation time. Entry, asset and version identifiers are local to the inventory. Exact matches of a public-key packet body share one asset and version, even when their packet headers use different length encodings. Each observed key packet retains its own occurrence. Use `identity` to see these peers and `catalog` or `lineage` to query the graph.

## Accepted inputs

The worker accepts up to 64 KiB of input, 256 packets and 64 key observations. Packet bodies must have a definite length within the input. The first packet must be a primary public key. Further public keys and subkeys contribute observations. User IDs, user attributes and signatures outside the binding checks stay opaque. The worker refuses secret-key, encrypted and compressed packets, unsupported key versions and algorithms, partial lengths and trailing input. A refused packet invalidates the inventory.

Version 4 supports RSA, NIST ECDSA and ECDH, legacy Ed25519 and Curve25519 ECDH. Version 6 supports RSA, NIST ECDSA, Ed25519, Ed448, X25519 and X448. The adapter checks the complete public material encoding for the supported layouts, including integer widths, curve point marker and length, ECDH parameter shape and the version 6 public material length. [OpenPGP packet framing](https://www.rfc-editor.org/rfc/rfc9580.html#section-4.2) and [key packet fields](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5).

ASCII armor supports `Version` and `Comment` display headers, LF or CRLF and an optional syntactically valid legacy CRC trailer. The trailer value is ignored. [OpenPGP ASCII armor](https://www.rfc-editor.org/rfc/rfc9580.html#section-6.2).

The graph records partial coverage. A role reflects the packet type. A [verified subkey binding](#verify-synthetic-subkey-bindings) provides separate signature evidence. The report contains fixed labels, numeric metadata and batch-local identifiers. Paths, user IDs, armor comments, public key bytes and fingerprints stay out of output.

## Read a synthetic Keybox copy

```sh
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-keybox-v1.kbx inventory
```

The fixture is a GnuPG 2.4.9 Keybox containing one synthetic public key. The reader accepts a version 1 Keybox header and version 1 or 2 public record framing around the supported OpenPGP packet formats. Each OpenPGP record contains one primary key followed by its associated packets. The reader bounds the metadata tables and checks a key block that ends immediately before the legacy SHA-1 checksum. The observed key count must agree with the record. The checksum detects corruption in current records. The record's fingerprints, times, user IDs and trust indexes provide no authority for the graph. The older MD5 variant is unsupported. [GnuPG record specification and writer](https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.4.9/kbx/keybox-blob.c).

Inventory entries include both the zero-based record position after the file header and the packet position within that record. Identical public-key packets in different records share one batch-local asset and retain separate occurrences. Local trust packets inside the key block remain opaque. The report counts OpenPGP records and skipped deleted and X.509 records. The file and packet limits still apply across the whole copy, along with a maximum of 256 records. Header-only Keyboxes and Keyboxes containing only skipped records return an empty inventory with partial coverage.

## Review declared GnuPG ownertrust

Select one synthetic public keyring and a synthetic text export in the format of `gpg --export-ownertrust`. The two files are read in the same sealed worker. The export can be at most 32 KiB and contain up to 256 records. Each record contains a 40-digit hexadecimal fingerprint, a decimal ownertrust value and a trailing colon. The worker accepts comments and LF or CRLF line endings. Duplicate fingerprints refuse the review.

```sh
set -o pipefail
dumbest-security synthetic-gnupg-ownertrust 2099-06-03T00:00:00Z \
  fixtures/openpgp-rsa-binding-v4.kbx fixtures/gnupg-ownertrust-v1.txt report
dumbest-security synthetic-gnupg-ownertrust 2099-06-03T00:00:00Z \
  fixtures/openpgp-rsa-binding-v4.kbx fixtures/gnupg-ownertrust-v1.txt snapshot |
  dumbest-security from-gnupg-ownertrust lineage ownertrust.000
dumbest-security synthetic-gnupg-ownertrust 2099-06-03T00:00:00Z \
  fixtures/openpgp-rsa-binding-v4.kbx fixtures/gnupg-ownertrust-v1.txt snapshot |
  dumbest-security-desktop --gnupg-ownertrust
```

The worker computes version 4 fingerprints from the selected primary public-key packets and uses them only for the join. The report retains the ownertrust level, the recorded disable flag, an input record position and the batch-local key and packet IDs. Unmatched, ambiguous and unsupported records have separate counts. Subkeys and primary keys with other fingerprint versions receive no ownertrust link. Paths, fingerprints, comments and key bytes stay inside the worker.

The link represents the exporting user's declared confidence in that key holder's certification of other keys. GnuPG's computed key and user ID validity, trust model and active key state require separate evidence. Verified subkey bindings keep their own signature evidence. The encrypted catalog can [archive the review from two tracked file versions](catalog.md#archive-gnupg-ownertrust-from-a-recorded-capture).

### Compare declared ownertrust across two captures

Select a synthetic keyring and export for each observation. The sealed worker compares public packet bodies and emits report-local key IDs. A key may move to another packet position or appear in another supported keyring encoding. Each public keyring is limited to 64 KiB and each export to 32 KiB.

```sh
set -o pipefail
dumbest-security synthetic-gnupg-ownertrust-comparison \
  2099-06-03T00:00:00Z 2099-06-04T00:00:00Z 2099-06-05T00:00:00Z \
  "$earlier_keyring" "$earlier_export" "$later_keyring" "$later_export" snapshot |
  dumbest-security from-gnupg-ownertrust-comparison report
```

For two declarations about the same primary key the report gives the recorded levels and disable flags and identifies a change in either. A declaration observed on one side has a different outcome depending on whether the other side also inventories that primary key. Missing data leaves the declaration unknown. The graph retains the two dated observations and the shared key identity. Use `lineage key.00` or `impact key.00` to inspect it, and `--gnupg-ownertrust-comparison` to open the snapshot in the desktop explorer. Portable snapshots retain the producer's equality observations. [Compare files from saved captures](catalog.md#compare-recorded-gnupg-ownertrust)

## Save and reopen a redacted inventory

Select `snapshot` instead of `inventory` to emit a metadata projection of at most 16 KiB. It includes the observation time, encoding, public packet positions and algorithm labels, and batch-local equality groups. Keybox reports include the coverage counts. Single reports with verified bindings use snapshot version 2. Single reports without verified bindings use the original version 1. The reader validates numbering, packet order, key and record totals, algorithm consistency and supported fields, then reconstructs the same graph as a direct read. The snapshot represents the producer's observations.

```sh
set -o pipefail
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-keybox-v1.kbx snapshot |
  dumbest-security put-openpgp /ABS/CATALOG /ABS/KEYS domain.synthetic pgp-01
dumbest-security get-openpgp /ABS/CATALOG /ABS/KEYS domain.synthetic pgp-01 |
  dumbest-security from-openpgp-snapshot identity entry.00
```

Use the [encrypted catalog](catalog.md#store-synthetic-openpgp-inventories) or the [isolated PostgreSQL test adapter](postgres.md#synthetic-openpgp-inventories). The native viewer accepts the same projection on anonymous stdin with `--openpgp-snapshot`. `from-openpgp-snapshot inventory` also works offline without a database. Keep projected metadata within the selected trust boundary.

## Inventory keys at recorded file occurrences

Save a synthetic metadata scan with `scan --record-move-evidence --save`. Select up to 16 recorded occurrences with their exact file paths. The catalog matches each occurrence to its recorded file version before the read worker receives approval. Keep the aggregate selection within 64 KiB and 64 observed key packets. Each file can independently use binary, ASCII armor or Keybox framing.

```sh
set -o pipefail
dumbest-security observe-occurrence-openpgp DB KEYS domain.synthetic SCAN OBSERVED_AT snapshot -- \
  occ.00000 /ABS/SYNTHETIC.kbx occ.00002 /ABS/SYNTHETIC.asc |
  dumbest-security put-openpgp DB KEYS domain.synthetic pgp-files
dumbest-security get-openpgp DB KEYS domain.synthetic pgp-files |
  dumbest-security from-openpgp-snapshot inventory
```

Equal public-key packet bodies share a version across the selected files. Each occurrence keeps its scan capture and ordinal, its packet position and, for Keybox input, its record position. Verified subkey bindings remain attached to the file where the worker checked the signature. A selected Keybox with no public-key records remains visible in the report. Use `from-openpgp-snapshot bindings` for verification evidence grouped by file, or `identity` and `lineage` to query a numbered `entry.NN`.

The version 4 snapshot fits the existing 16 KiB archive and reopens in both catalogs. The native `--openpgp-snapshot` viewer shows the recorded files and opens the lineage of a selected entry. The catalog approves file versions locally. The portable snapshot carries numeric anchors and redacted public metadata for offline use.

Use a recorded inventory from the same scan to [review public keys in declared GnuPG keyrings](catalog.md#review-public-keys-in-declared-gnupg-keyrings).

## Compare OpenPGP keys across recorded file captures

Select the exact occurrences from two SQLCipher scans saved with `--record-move-evidence`. The capture completion times and observation times must each increase. Supply a comparison time at or after the later observation. Each dated selection accepts up to 16 files, 64 KiB of input and 64 observed key packets.

```sh
set -o pipefail
dumbest-security compare-occurrence-openpgp DB KEYS domain.synthetic EARLIER_RUN EARLIER_AT \
  LATER_RUN LATER_AT COMPARED_AT snapshot -- \
  occ.00000 /ABS/SYNTHETIC-EARLIER.kbx -- \
  occ.00001 /ABS/SYNTHETIC-LATER.asc |
  dumbest-security put-openpgp DB KEYS domain.synthetic pgp-change
dumbest-security get-openpgp DB KEYS domain.synthetic pgp-change |
  dumbest-security from-openpgp-snapshot comparison
```

The catalog approves both selections in one transaction. A file path shared by both selections can use one pinned descriptor if its current file version matches both records. Each capture may mix binary packets, ASCII armor and Keyboxes. The worker compares exact public-key packet bodies and retains each observed record and packet at its original file occurrence. Signature binding evidence belongs to the file where the worker verified the signature. A key seen on one side describes that selection's coverage. Rotation and revocation require separate evidence.

Use `comparison` for a summary, `inventory` for both captures with their file positions, and `bindings` for the verified bindings per file. Binding positions refer to the entry order within that file. The version 5 snapshot fits the existing 16 KiB archive and reopens through either catalog. The desktop source view shows both captures and opens lineage from a selected packet.

Use a saved version 5 pair with two recorded GnuPG format lineage reports to [compare keys in the declared keyrings](catalog.md#compare-declared-gnupg-keyrings-across-captures).

## Trace declared workloads from recorded OpenPGP keys

Save a synthetic SQLCipher scan with `--record-move-evidence` and attach a [workload declaration batch](catalog.md#store-portable-workload-references) to that run. Select matching file versions from the scan when starting the review.

```sh
set -o pipefail
dumbest-security observe-occurrence-openpgp DB KEYS domain.synthetic RUN OBSERVED_AT \
  workload-snapshot --references-through 1 --known-at KNOWN_AT --as-of EFFECTIVE_AT -- \
  occ.00000 /ABS/SYNTHETIC.kbx occ.00001 /ABS/SYNTHETIC.asc |
  dumbest-security from-openpgp-workload-review
```

The local catalog verifies the selected file versions and reads the visible declaration receipt in one transaction. Use `workload-report` for a direct result. The report retains the original packet positions and the active declarations for each selected file. Each batch-local key lists the distinct workloads with active declarations for a file containing that key. A declaration to an empty Keybox appears on the file row without adding a key to the review. These are potential impacts from declared references to files. Actual key use requires separate evidence.

The evaluation date and knowledge date default to the key observation time. Use `--as-of` to evaluate declaration intervals independently, and `--known-at` to include only declarations observed by that date. Keep the knowledge date at or after the key observation. Changing either date leaves the key evidence tied to its original observation. The optional receipt cutoff pins the catalog's declaration journal for this query. Use cutoff zero to review before any declaration was attached.

The bounded review snapshot contains the redacted inventory and selected declarations. The sealed replay uses an anonymous pipe and opens no sources or catalogs. Add `key key.00` to `from-openpgp-workload-review` for just the files and packet positions supporting that key, with the active declarations for those files. Add `workload 7` for the selected files referenced by that workload, with its active declarations and the public packets observed in those files. The workload query retains a referenced empty Keybox. Use the same review to resolve capture-local key IDs and numeric workload slots. Unknown keys and workloads without active declarations return a refusal.

Pipe `workload-snapshot` into `dumbest-security-desktop --openpgp-workload-review` to inspect the same evidence in the native window. Filter by key or by workload, then select a packet occurrence to open its identity and signature lineage. **OpenPGP workloads** returns to the review with the selected filter. The `ds_sdk::openpgp_workloads` module exposes the same typed filter to local callers.

Use [the explicit PostgreSQL source binding](postgres.md#reopen-openpgp-workload-reviews) to replay the same review against a PostgreSQL catalog. Select `source SCAN_NUMBER` when observing the approved file versions to export the bounded redacted inventory and its originating scan for that destination run.

## Compare declared OpenPGP workloads across captures

Stream one version 5 [recorded key comparison](#compare-openpgp-keys-across-recorded-file-captures), the earlier and later `workload-snapshot` reviews, and an explicit numeric workload alignment. Use the same ordered file selections and observation times in the key comparison and the two reviews. The sealed reader verifies each complete redacted inventory against its corresponding endpoint before applying the paired worker's exact public-key associations.

```sh
set -o pipefail
{
  dumbest-security compare-occurrence-openpgp DB KEYS domain.synthetic EARLIER_RUN EARLIER_AT \
    LATER_RUN LATER_AT COMPARED_AT snapshot -- \
    occ.00000 /ABS/SYNTHETIC-EARLIER.kbx -- occ.00001 /ABS/SYNTHETIC-LATER.asc
  dumbest-security observe-occurrence-openpgp DB KEYS domain.synthetic EARLIER_RUN EARLIER_AT \
    workload-snapshot -- occ.00000 /ABS/SYNTHETIC-EARLIER.kbx
  dumbest-security observe-occurrence-openpgp DB KEYS domain.synthetic LATER_RUN LATER_AT \
    workload-snapshot -- occ.00001 /ABS/SYNTHETIC-LATER.asc
  printf '%s\n' '{"workloads":[{"earlier":7,"later":19}]}'
} | dumbest-security compare-openpgp-workload-reviews
```

Each review keeps its own knowledge date, effective date and reference receipt cutoff. Keep the effective dates in chronological order. The alignment requires one-to-one pairs of workloads known at the respective endpoints and declared for one or more selected files. Matching numeric slots stay unpaired unless explicitly aligned. The result includes declarations outside the file selection as an endpoint count.

The report uses the key and packet IDs from the paired inventory at both endpoints. A matched key can occur at a different file ordinal, Keybox record or packet position. The result lists shared keys and differences among the selected active references. An empty, fully observed Keybox contributes an empty key set. When one side lacks active selected references or an active Keybox skipped deleted records, the report retains positive shared observations and withholds earlier-only and later-only differences. A difference describes the reviewed selections. Evidence of rotation, revocation or actual workload use requires a separate observation.

Add `--snapshot` to emit a portable comparison. Replay it with `from-openpgp-workload-comparison` or open it in Wayland with `dumbest-security-desktop --openpgp-workload-comparison`. Expand an aligned workload and select a packet to inspect its lineage from the original capture. Either endpoint review can come from the [bound PostgreSQL replay](postgres.md#reopen-openpgp-workload-reviews).

Use the [encrypted SQLCipher archive](catalog.md#store-openpgp-workload-comparisons) or [isolated PostgreSQL archive](postgres.md#archive-openpgp-workload-comparisons) to preserve and reopen the same comparison alongside subsequent observations.

## Compare two synthetic OpenPGP captures

Select two regular local files and give their observation times in strictly increasing order. The comparison time is at or after the later observation. Each source may independently use binary public packets, ASCII armor or Keybox framing. The worker pins and checks both files before parsing and applies the same byte, packet and key limits independently to each capture.

```sh
dumbest-security synthetic-openpgp-between \
  2026-03-01T00:00:00Z /ABS/SYNTHETIC-EARLIER.kbx \
  2026-03-02T00:00:00Z /ABS/SYNTHETIC-LATER.asc \
  2026-03-03T00:00:00Z comparison
```

The comparison reports public-key groups observed in both captures, in the earlier capture only, and in the later capture only. Key groups use exact public packet bodies. Occurrences retain their capture, role and original packet position. The `bindings` query lists verification evidence for each capture separately. Each binding's numeric positions refer to the entry order in its own inventory. The lineage graph shares key versions only for exact matches and attaches binding observations to the capture where the signature was checked.

Use `snapshot` for the version 3 paired projection. It retains both bounded inventories and their one-to-one group matches in the same 16 KiB limit as the single report. Open it with `from-openpgp-snapshot comparison` or `dumbest-security-desktop --openpgp-snapshot`. Both catalogs accept it in the existing OpenPGP collection. The snapshots describe partial observations. A key seen on one side or a binding verified only on one side is insufficient evidence of deletion, rotation or revocation.

## Verify synthetic subkey bindings

The sealed reader verifies supported subkey-binding signatures over the actual primary and subkey packets in the selected input. A verified signature creates a `SIGNED_BY` edge from the subkey version to the primary version. The `bindings` query reports the primary and subkey entry positions, signature packet position, declared signature creation time and whether a cross-signature was verified. The graph records the supplied observation time separately and leaves the relationship validity interval unknown. [OpenPGP binding signature types](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.1.8).

```sh
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-rsa-binding-v4.kbx bindings
dumbest-security synthetic-openpgp-file 2026-03-01T00:00:00Z \
  fixtures/openpgp-rsa-binding-v4.kbx lineage version.01
```

Verification supports RSA with 2048 to 8192 bits and SHA-256, SHA-384 or SHA-512, P-256 ECDSA with SHA-256, and P-384 ECDSA with SHA-384 in versions 4 and 6. It also supports legacy Ed25519 for version 4 and Ed25519 for version 6. The verifier checks the version-specific hash framing, the signed creation time and, when present, the signed issuer fingerprint and signature expiration. For signing-capable subkeys it also requires a valid embedded primary-key binding signature. An RSA general-purpose key explicitly restricted to encryption by the signed key flags follows the encryption-only binding rule. Unknown critical signature fields, malformed or unsupported signatures, expired signatures and signatures with future creation times yield no verified edge. [OpenPGP signature packet and verification framing](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.2.3).

The report establishes that a supplied primary key signed the supplied subkey binding. Authenticating the primary key, checking revocation and key expiry, and evaluating trust and usage policy require separate evidence. The verifier records partial coverage. Snapshot queries reconstruct the producer's verified assertions. A new cryptographic verification requires the original explicitly selected public packets.
