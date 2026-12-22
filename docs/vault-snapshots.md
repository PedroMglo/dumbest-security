# Synthetic vault metadata snapshots

`synthetic-vault` reads one versioned JSON envelope from an anonymous pipe. The CLI installs the same filesystem and network restrictions as `from-snapshot` before consuming input. The command accepts no path or provider connection settings. Use a trusted local producer and the checked-in [synthetic fixture](../fixtures/vault-snapshot-v1.json).

```sh
set -o pipefail
cat fixtures/vault-snapshot-v1.json | dumbest-security synthetic-vault metadata
cat fixtures/vault-snapshot-v1.json | dumbest-security synthetic-vault lineage version.1.2
```

Version 1 accepts up to 64 KiB, 64 items, eight versions per item and 128 records in each of `references`, `leases` and `audit`. The required top-level fields are `schema_version`, `provider`, `captured_at`, `items`, `references`, `leases` and `audit`. The provider label is one of `openbao`, `infisical` and `secret_manager`. This is a shared fixture format. Native exports and provider APIs are outside its scope.

| Record | Accepted fields |
| --- | --- |
| Item | `slot`, `kind` (`password`, `token`, `private_key` or `other`), `versions` |
| Version | `ordinal`, `created_at`, optional `expires_at` and `replaces` |
| Workload reference | `workload`, `target`, `declared_at` |
| Lease | `slot`, `target`, `issued_at`, `expires_at` |
| Audit request | `slot`, `target`, `at`, `operation` (`read_requested`, `issue_requested`, `renew_requested` or `revoke_requested`) |

Slots and ordinals are positive 16-bit integers. `target` is a pair of item slot and version ordinal in the same envelope. Dates are RFC3339. Unknown fields, duplicates, dangling references and invalid dates or intervals cause a fixed error with no input echoed. The schema accepts no credential value, source path, provider account ID, URL, label or audit payload. It bounds accepted fields but cannot authenticate the snapshot or verify that the caller supplied synthetic data.

`metadata` returns the accepted envelope. Graph queries use per-envelope IDs and partial coverage. A rotation connects an explicitly named prior version to its successor. A reference records a declaration and supports possible impact. Lease and audit records appear only in the metadata view. A lease does not end version validity, and a request does not establish access, successful authentication or revocation. The capture time records when the assertion was observed. It does not establish freshness or current provider state. The command creates no catalog records and has no automatic rotation or cross-snapshot matching.

## Inspect a synthetic KeePass header

`synthetic-kdbx-file` checks the outer header of one explicitly selected regular local file, independent of its extension. `synthetic-kdbx` accepts the same prefix on an anonymous input pipe. The 8 KiB budget includes the outer header and, for KDBX 4, the 32-byte SHA-256 checksum and 32-byte HMAC. The file worker seals the pinned descriptor, reads up to the budget, checks the file version again and closes the descriptor before parsing. A larger file is accepted when this frame fits in the prefix. A pipe input larger than 8 KiB is refused.

```sh
dumbest-security synthetic-kdbx-file 2026-03-01T00:00:00Z synthetic-fixture.kdbx report
dumbest-security synthetic-kdbx-file 2026-03-01T00:00:00Z synthetic-fixture.kdbx lineage occ.kdbx
```

The report covers KDBX 3.1, 4.0 and 4.1 with the built-in AES-256-CBC and ChaCha20 ciphers and optional GZip. It gives the declared algorithms and numeric KDF parameters. Version 3.1 reports AES-KDF rounds from the older header layout. Version 4 also supports Argon2d and Argon2id and records whether public custom data is present. Salts, seeds, IVs, hash bytes, MAC bytes, plugin contents, filenames and payload bytes stay out of output. Unknown fields or algorithms, malformed or duplicate mandatory fields, inconsistent lengths and a mismatched unkeyed header checksum cause refusal. [KeePass KDBX file format](https://keepass.info/help/kb/kdbx.html), [KeePassXC 3.1 writer](https://github.com/keepassxreboot/keepassxc/blob/2.8.0/src/format/Kdbx3Writer.cpp).

The KDBX 4 checksum detects corruption in the supplied header. A modified header with a recomputed checksum can still pass. Version 3.1 leaves the checksum result null because verification would require the encrypted XML. The report marks the HMAC as unchecked. The worker performs zero key derivations and reads the encrypted body only as opaque bytes that might fall inside the initial prefix. Graph queries expose the `kdbx.outer-header.v1` observation of `occ.kdbx` with partial coverage. Entry metadata, consumers and vault identity remain outside the header format.

## Authenticate a synthetic KeePass container

`synthetic-kdbx-auth-file RFC3339 PATH report` verifies the header and encrypted block stream of an explicitly selected synthetic KDBX 4.0 or 4.1 file. It accepts AES-KDF, Argon2id and Argon2d with the Argon2 versions 1.0 and 1.3 defined by KDBX. Supply the password as exact UTF-8 bytes on anonymous stdin, with no trailing newline. The following password belongs to the bundled synthetic fixtures.

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx-auth-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-authenticated-v1.kdbx report
```

The worker checks the header checksum and HMAC, each ciphertext block in order, and the authenticated empty terminator at the end of the file. The report carries the header labels and number of authenticated ciphertext blocks. The corresponding graph uses the `kdbx.authenticated-envelope.v1` observation with partial coverage. The payload stays encrypted throughout this worker. The [KeePass KDBX specification](https://keepass.info/help/kb/kdbx.html) defines the authentication framing.

Limits for this experiment are 4 MiB per database file, 8 KiB for the complete outer frame, 256 password bytes, two million AES-KDF rounds and 4,096 ciphertext blocks. Argon2 accepts at most 128 MiB of memory, 64 iterations, 16 lanes and a product of declared memory bytes and iterations of at most 1 GiB. The worker checks these bounds before allocating the workspace, converts bytes to whole KiB and processes the lanes on a single thread. Its owned workspace is cleared on return. Additional master-key components and optional Argon2 secret or associated data fields require separate support. Wrong passwords, invalid lengths and failed integrity checks produce the same fixed refusal with empty stdout. [KDBX file format](https://keepass.info/help/kb/kdbx.html), [KeePassXC Argon2 parameter conversion](https://github.com/keepassxreboot/keepassxc/blob/2.8.0/src/crypto/kdf/Argon2Kdf.cpp).

## Open a synthetic KeePass file with a key file

Authentication and both inventory modes accept `--key-file KEY_PATH` between the database path and the query. A nonempty anonymous stdin pipe supplies the password component before the key-file component. For a database that opens with its key file alone, supply an empty anonymous pipe. Each invocation derives the selected composite key once. [KDBX key computation](https://keepass.info/help/kb/kdbx.html).

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx-inventory-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-password-and-key-v1.kdbx --key-file fixtures/kdbx-synthetic-v2.keyx inventory
printf '%s' '' |
  dumbest-security synthetic-kdbx-auth-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-key-only-v1.kdbx --key-file fixtures/kdbx-synthetic-v2.keyx report
```

The worker pins the key file and database as distinct local regular files. It bounds the key file to 64 KiB, checks each file version and closes both descriptors before handling the password and deriving the key. It accepts UTF-8 KeePass XML key files v1 and v2, exactly 32 raw bytes and exactly 64 ASCII hex characters. Other nonempty file contents use SHA-256. Inputs beginning with a UTF-8 XML declaration, comment, document type or `KeyFile` marker must parse as a supported key document. The v2 checksum must match the first four bytes of SHA-256 of the decoded key. The key buffer, checksum and source path are absent from reports and snapshots. [KeePass key file formats](https://keepass.info/help/base/keys.html), [KeePassXC XML key file handling](https://github.com/keepassxreboot/keepassxc/blob/2.8.0/src/keys/FileKey.cpp).

## Read a synthetic KeePass inventory

`synthetic-kdbx-inventory-file RFC3339 PATH inventory` uses the same pinned file, anonymous password input and KDBX 4 authentication limits. After every HMAC has passed, the worker decrypts AES-256-CBC or ChaCha20 and accepts uncompressed data or one complete GZip member. It caps expanded data at 8 MiB. The [bundled synthetic fixture](../fixtures/kdbx-inventory-v1.kdbx) contains one nested group, one entry with two revisions and one attachment. [KeePass KDBX file format](https://keepass.info/help/kb/kdbx.html).

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx-inventory-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-inventory-v1.kdbx inventory
```

Use [the fixture saved by KeePassXC](../fixtures/kdbx-argon2id-v1.kdbx) with the same command and password to try Argon2id. It uses 64 MiB with three iterations and two lanes, and carries one current entry and one historical revision. The [Argon2d 1.0 fixture](../fixtures/kdbx-argon2d-v1.kdbx) is independently generated with OpenSSL.

The report contains the authenticated envelope, group positions and their parents, the entry positions and their groups, current and historical revisions, and the number of embedded attachments. Revision metadata includes the declared modification time in Unix seconds when present and a `password_field` label of `absent`, `present` or `protected`. An empty password field still counts as a field. Names, UUIDs, cleartext field values, protected field bytes and attachment bodies stay inside the worker. The worker leaves the inner protected streams encrypted and clears its owned password, key, decrypted data and selected XML buffers on return.

The XML reader accepts up to 64 groups, 64 entries, eight historical revisions per entry and 64 attachments. It accepts UTF-8 XML 1.0, bounds depth and event count, and refuses document type declarations and custom entities. See the [limits in the reader](../crates/discovery/src/kdbx/inventory/xml.rs).

Use `lineage occ.00.03` in place of `inventory` to query the fixture's current revision. Graph IDs are local to the report. History keeps the order declared in the file, with the current revision last. `STORED_IN` links each revision occurrence to the selected vault and coverage is partial. Revision timestamps describe the file's metadata. The graph leaves validity intervals, password rotation and credential equality unasserted.

## Read a synthetic KDBX 3.1 inventory

`synthetic-kdbx3-inventory-file` accepts a KDBX 3.1 fixture with AES-256-CBC and AES-KDF. It supports the same explicit password and key-file inputs, a 4 MiB database cap and up to 20 million AES-KDF rounds. The worker decrypts within the sealed process and checks the stream-start bytes, each plaintext block's index and SHA-256 hash, the final empty block and the SHA-256 header checksum inside the XML. It accepts a GZip stream of up to 8 MiB after expansion, or uncompressed XML. The report marks `header_hmac_checked` as `false`. [KeePass KDBX header and data checks](https://keepass.info/help/kb/kdbx_4.html).

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx3-inventory-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-legacy-inventory-v1.kdbx inventory
```

The fixture saved by KeePassXC contains one current entry, two historical revisions and one attachment. The reader parses the XML modification dates and counts the binary records in `Meta/Binaries`. Embedded attachment bodies stay inside the worker. Use `lineage occ.00.03` for the current revision. The legacy graph records partial coverage and gives `STORED_IN` edges declared confidence.

## Reopen a redacted KeePass snapshot

The `snapshot` query emits the version, UTC observation time, group and entry positions, revision dates and password-field flags, and attachment count. A standalone KDBX 3.1 snapshot uses version 2 and carries `integrity: kdbx3_plaintext_hashes`. Use the metadata locally with the CLI, desktop or a catalog. Snapshot versions accept one object of up to 64 KiB with a single root group, parents at earlier positions, bounded entries and history, and recognized field labels and dates. Treat a snapshot as evidence from the synthetic producer. Cryptographic checks occur when opening the source file.

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx-inventory-file 2026-03-01T00:00:00Z \
    fixtures/kdbx-inventory-v1.kdbx snapshot |
  dumbest-security from-keepass-snapshot lineage occ.00.03
```

The [example snapshot](../fixtures/keepass-snapshot-v1.json) also opens with `from-keepass-snapshot inventory` and `dumbest-security-desktop --keepass-snapshot` on anonymous stdin. The native viewer requires a trusted local Wayland session. Save and reopen snapshots through the [encrypted catalog](catalog.md#store-synthetic-keepass-inventories) or the [isolated PostgreSQL broker](postgres.md#synthetic-keepass-inventories).

### Inventory a recorded KeePass file and its key file

Save a synthetic scope using `scan --record-move-evidence --save`. Select the vault's occurrence and path from that capture. If the vault uses a key file, select its distinct occurrence and path from the same capture. Select `kdbx4` or `kdbx3` for the inventory reader. The example uses a password and a key file from the synthetic fixtures. A key-file-only fixture takes an empty anonymous pipe.

~~~sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security observe-occurrence-keepass DB KEYS domain.synthetic SCAN \
    2099-06-03T00:00:00Z kdbx4 -- VAULT_OCC VAULT_PATH KEY_OCC KEY_PATH |
  dumbest-security put-keepass DB KEYS domain.synthetic vault-review

dumbest-security get-keepass DB KEYS domain.synthetic vault-review |
  dumbest-security from-keepass-snapshot source
~~~

The catalog process checks the exact file versions through a private approval pipe. The vault worker matches those versions again on pinned descriptors and closes the descriptors before reading the password. A changed, untracked or incorrectly paired source causes refusal. The snapshot retains the capture and occurrence ordinals as version 3 for KDBX 4 or version 4 for KDBX 3.1. It carries the same redacted inventory as the standalone reader. Paths, filesystem version tags and unlock material stay in the local workers.

The source query shows the capture and selected ordinals. The existing CLI lineage query and desktop show the two recorded file dependencies on the vault source. The snapshot stays readable after the original files change. Its capture coordinates remain scoped to the producer when transferred to another catalog. [Local archive](catalog.md#store-synthetic-keepass-inventories), [PostgreSQL archive](postgres.md#synthetic-keepass-inventories)

### Review the declared consumers of a recorded KeePass inventory

Save the recorded inventory and attach [workload declarations](catalog.md#store-portable-workload-references) to its original scan. The review joins declarations for the vault and key file separately, using their exact occurrence positions. The report shows active, ended, future and later-discovered declarations for each selected file. The receipt summary covers the whole declaration batch.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-keepass-workloads DB KEYS domain.synthetic vault-review

printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-keepass-workloads DB KEYS domain.synthetic vault-review --snapshot |
  dumbest-security from-keepass-workload-review impact file.key
~~~

Both dates default to the inventory observation date. Set `effective_at` to evaluate the declared intervals and `known_at` to select evidence available by that date. The effective date must be at or after scan completion and the knowledge date must include the inventory observation. When the effective date precedes the inventory, the graph shows the active file declarations and the report marks the inventory as later evidence. Include `references_through` to replay the same receipt prefix. Cutoff zero selects the empty prefix.

The relationships represent declarations about files. An individual vault entry requires its own evidence of use. Use `from-keepass-workload-review report` to replay a portable review, or send it to `dumbest-security-desktop --keepass-workload-review` for the file and workload links. [PostgreSQL workload reviews](postgres.md#review-workloads-for-bound-keepass-inventories)

## Compare two synthetic KeePass captures

`synthetic-kdbx-between` checks two distinct, explicitly selected KDBX 4 files. Supply capture times in increasing order and a comparison time at or after the later capture. Choose captures from the same authorized vault history. The worker pins and checks both files, verifies both complete authenticated envelopes, then compares their entry UUIDs inside the sealed worker.

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security synthetic-kdbx-between \
    2026-03-01T00:00:00Z fixtures/kdbx-comparison-earlier-v1.kdbx \
    2026-03-02T00:00:00Z fixtures/kdbx-comparison-later-v1.kdbx \
    2026-03-03T00:00:00Z comparison
```

By default, the anonymous pipe supplies one shared password, including zero bytes for two key-file-only captures. Use `--key-file PATH` before the query for a shared key file. Use `--earlier-key-file PATH` or `--later-key-file PATH` to select key files separately. The worker pins each selected key file as a distinct regular file and applies the same 64 KiB limit as for a single vault.

Use `--separate-passwords` when the captures need different passwords. Send the earlier password first, then the later password, each preceded by its unsigned 16-bit little-endian byte length. Each password is at most 256 UTF-8 bytes. Supply a zero length for a capture that uses only its key file. The worker requires exactly two frames followed by EOF. These options also support a shared key file alongside separate passwords.

The earlier re-keyed fixture uses its XML key file alone. The later fixture uses a different key file and a 30-byte password. The following example writes a synthetic key file in the checkout and sends password lengths 0 and 30 on the pipe.

```sh
set -o pipefail
key_dir="$(mktemp -d "$PWD/rekey.XXXXXXXX")" || exit 1
printf '%s' 'SYNTHETIC-COMPARISON-KEY-00000001' > "$key_dir/later.key" || exit 1
printf '\000\000\036\000%s' 'SYNTHETIC after envelope rekey' |
  dumbest-security synthetic-kdbx-between \
    2026-03-01T00:00:00Z fixtures/kdbx-comparison-earlier-rekeyed-v1.kdbx \
    2026-03-02T00:00:00Z fixtures/kdbx-comparison-later-rekeyed-v1.kdbx \
    2026-03-03T00:00:00Z --separate-passwords \
    --earlier-key-file fixtures/kdbx-synthetic-v2.keyx --later-key-file "$key_dir/later.key" comparison
```

`comparison` lists the matched entry positions and the positions present in each capture alone. The fixture's shared entry moves from position 0 to position 1. Positions apply only to the named capture. UUIDs stay inside the source worker. Comparison evidence concerns entry identity. The report leaves password equality, rotation, deletion and group identity unasserted.

`snapshot` exports both redacted inventories and their one-to-one position matches in one object of up to 128 KiB. Reopen the [example comparison](../fixtures/keepass-comparison-v1.json) through the CLI or `dumbest-security-desktop --keepass-comparison`. The graph gives the two captures independent node IDs and partial coverage. A declared `SAME_ENTRY_AS` relation connects matching entries at the comparison time. Impact propagation uses its existing dependency evidence.

```sh
set -o pipefail
cat fixtures/keepass-comparison-v1.json |
  dumbest-security from-keepass-comparison lineage later.entry.01 --as-of 2026-03-03T00:00:00Z
```

Use the [encrypted catalog](catalog.md#store-synthetic-keepass-comparisons) or the [isolated PostgreSQL broker](postgres.md#synthetic-keepass-comparisons) to save the comparison for later queries.

## Compare KeePass inventories from recorded scans

`compare-occurrence-keepass` checks two distinct KDBX 4 files against two ordered scans saved with `--record-move-evidence`. Supply the vault occurrence first in each selection, followed by its optional key-file occurrence and path. A shared key path must appear in both selections. The catalog checks the exact file version at each occurrence in a single transaction. Keep a separate copy of each version to compare. A replaced or rewritten file fails the recorded version check.

With one vault at position zero in each scan, pipe the redacted comparison into the local archive as follows. Use observation times that follow the respective scan completions and put the comparison time at or after the second observation.

```sh
set -o pipefail
printf '%s' 'SYNTHETIC vault envelope only' |
  dumbest-security compare-occurrence-keepass \
    "$catalog_dir" "$key_dir" domain.synthetic \
    first 2099-06-03T00:00:00Z second 2099-06-04T00:00:00Z 2099-06-05T00:00:00Z \
    -- occ.00000 "$earlier_vault" -- occ.00000 "$later_vault" |
  dumbest-security put-keepass-comparison "$catalog_dir" "$key_dir" domain.synthetic pair

dumbest-security get-keepass-comparison "$catalog_dir" "$key_dir" domain.synthetic pair |
  dumbest-security from-keepass-comparison source
```

The command requires anonymous stdin and stdout. It accepts the same shared password or `--separate-passwords` framing as the standalone comparison. The portable version 2 comparison preserves both capture sequences and their selected vault and key-file positions. Replay can show the sources, entry membership or lineage from either capture. The archived bytes can be reopened after the source files change. Entry membership and file dependencies describe distinct evidence. The report leaves workload mappings and password changes unasserted.

## Compare declared KeePass workloads

Start with the paired inventory produced by `compare-occurrence-keepass` and two portable reviews produced by `review-keepass-workloads --snapshot`. Each review must contain the exact inventory from the corresponding side of the pair. The `earlier-snapshot` and `later-snapshot` queries export those inventories on an anonymous pipe. The reviews use the reference journal of the archived scans.

The example assumes the paired inventory is archived as `pair` and the selected files carry workload declarations for earlier workload 7 and later workload 70. Export each inventory from that archive and save it under its own inventory ID.

```sh
set -o pipefail
for side in earlier later; do
  dumbest-security get-keepass-comparison "$catalog_dir" "$key_dir" domain.synthetic pair |
    dumbest-security from-keepass-comparison "$side-snapshot" |
    dumbest-security put-keepass "$catalog_dir" "$key_dir" domain.synthetic "$side" || exit 1
done

{
  dumbest-security get-keepass-comparison "$catalog_dir" "$key_dir" domain.synthetic pair || exit 1
  for side in earlier later; do
    printf '%s\n' '{"schema_version":1}' |
      dumbest-security review-keepass-workloads "$catalog_dir" "$key_dir" domain.synthetic "$side" --snapshot || exit 1
  done
  printf '%s\n' '{"workloads":[{"earlier":7,"later":70}]}'
} |
  dumbest-security compare-keepass-workload-reviews --snapshot |
  dumbest-security put-keepass-workload-comparison "$catalog_dir" "$key_dir" domain.synthetic impact

dumbest-security get-keepass-workload-comparison "$catalog_dir" "$key_dir" domain.synthetic impact |
  dumbest-security from-keepass-workload-comparison
```

The comparison requires four JSON records on the pipe. It retains the two effective and knowledge dates, immutable receipt cutoffs, and active, ended or future declarations at each selected file. Workloads align only through the supplied one-to-one mapping. A key file outside a selection makes that role inconclusive. An active declaration in only one capture means exactly that within the archived review. Entry membership remains visible alongside the file-level comparison. Entry-level usage still requires separate evidence.

Use `from-keepass-workload-comparison lineage later.workload.70` to inspect active declared references in the later review. The paired graph uses separate workload IDs per capture. The same record opens with `dumbest-security-desktop --keepass-workload-comparison` or can be sent to the [PostgreSQL archive](postgres.md#archive-keepass-workload-comparisons).

### Replay against the saved KeePass evidence

Supply the saved inventory comparison and the two saved inventories used to build the workload comparison. The following example reopens the archive above.

```sh
printf '%s\n' '{"schema_version":1,"inventory_comparison":"pair","earlier":"earlier","later":"later"}' |
  dumbest-security replay-keepass-workload-comparison \
    "$catalog_dir" "$key_dir" domain.synthetic impact |
  dumbest-security from-keepass-workload-comparison
```

In one read transaction the catalog loads the pair and reconstructs both workload reviews at the archived effective dates, knowledge dates and reference cutoffs. The result is returned only when the inventory comparison and both reconstructed reviews agree exactly with the archive. Later declarations stay outside the archived cutoffs. The archived alignment remains an explicit operator declaration. This replay uses catalog evidence, so it works after the synthetic vault files move. [PostgreSQL replay](postgres.md#replay-a-keepass-workload-comparison-from-its-sources)
