# Public certificate experiment

The Rust crate ds-pki operates in sealed synthetic workers. `dumbest-security synthetic-pki RFC3339 QUERY` accepts a caller-supplied public bundle over an anonymous stdin pipe. `synthetic-pki-file RFC3339 PATH QUERY` accepts an explicitly selected synthetic regular file under the same byte limit. Both bind the projected graph to the same local queries as `demo`. The scanner does not call the parser while walking a source. The PKI worker opens no trust store or database.

The synthetic format worker can label a complete [DER certificate, request or key envelope](file-profiles.md#recognize-der-certificates-and-keys-by-contents) or [Java KeyStore](file-profiles.md#recognize-a-java-keystore-by-contents) before an operator selects an evidence workflow.

- Accept one DER certificate, a PEM certificate bundle with up to one PKCS#8 key envelope, an OpenSSL trusted-certificate PEM bundle, a certificate-only PKCS#7 bundle, JKS v1 or v2, or a PKCS#12 container with readable X.509 bags or well-formed encrypted safes. The limits are 12 certificate positions, 16 KiB per block and 64 KiB of input. The standalone projection requires distinct certificates. Refuse unsupported PEM blocks, trailing data and duplicate certificate extensions. Limit extension and subject alternative name counts.
- Project key algorithm family, CA flag, key usage bits, SAN count, validity bounds, explicit evaluation time status and unsupported critical extensions. Certificate validity includes the final second under RFC 5280. No ambient clock, subject, issuer name, serial, SAN strings, raw key or digest leaves the worker.
- Signature candidates require identical encoded issuer and subject names plus local signature verification. Multiple candidates remain visible. Exact SubjectPublicKeyInfo matches refer to bundle indexes only. Neither indicates actual deployment, chain trust, revocation status, path authorization or ownership. Unsupported signature algorithms can yield no match.
- A separate DER CSR check reports the algorithm only after verifying the request's signature. It makes no issuance assertion.

Run `cargo test --offline --locked -p ds-pki --test certificates`. rcgen generates ephemeral synthetic keys and certificates before sealing. Tests cover cross-signing, a same-name unrelated CA, renewal, expiry boundaries, modified CSR, duplicate and mixed bundles, every truncated prefix of a generated leaf and output redaction. Parsing uses x509-parser and signature verification uses ring. Larger adversarial corpora and independent review remain release gates.

The inventory pipe grows its input buffer as it reads. Recorded file readers allocate buffers for the checked file sizes and leave room for the growth check. The sealed readers refuse unavailable input buffers before emitting a snapshot. The [Fedora pressure tests](validation.md#inventory-public-certificates-and-keys-under-memory-pressure) exercise the pipe and recorded file boundaries.

For certificate-only PEM bundles, inventory and path verification accept full lines beginning with `#` between blocks and at the start or end of the file. The worker checks every certificate and preserves the exact block order used by inventory positions and explicit trust selections. Comment text stays inside the worker. The usual certificate, block and input size limits apply.

### Inventory certificates in a PEM file containing a key

The inventory accepts one `PRIVATE KEY` or `ENCRYPTED PRIVATE KEY` PKCS#8 envelope anywhere among uncommented certificate blocks. It checks the key envelope and clears the decoded key buffer inside the worker. The report retains the public certificate positions in their original order. The format report can separately record the [co-location of certificate and key structures](file-profiles.md#find-certificates-and-a-pkcs8-key-in-the-same-pem-file).

Recorded inventories and certificate comparisons accept the same PEM files. Comparisons describe the public certificates and their encoded public keys. The [recorded path verifier](#verify-a-path-at-recorded-file-occurrences) can also use the public certificates from the original combined file when given the explicit option. The standalone verifier accepts DER certificates and certificate-only PEM.

### Inventory public certificates in a PKCS#7 bundle

The inventory accepts certificate-only PKCS#7 SignedData in DER or in a single `PKCS7` or `CMS` PEM block. It extracts up to 12 complete X.509 certificates in the order encoded in the certificate set. The usual 64 KiB inventory limit and 16 KiB per-certificate limit apply. The supported envelope has empty digest and signer sets and no embedded payload or CRLs. Trust evaluation uses the explicitly selected certificate path workflow.

The standalone inspector, recorded occurrence inventory and certificate comparison accept this input. The same certificates in DER and PEM containers retain their exact DER identities. A recorded inventory retains the scan position of the bundle and the positions of its certificates. The portable snapshot carries these positions and redacted public metadata.

### Inventory OpenSSL trusted-certificate PEM files

The inventory and comparison workers accept `TRUSTED CERTIFICATE` blocks produced by OpenSSL, including bundles that also contain ordinary `CERTIFICATE` blocks. They validate the optional X.509 auxiliary record and keep only the original certificate DER in the order it appears in the file. The report omits aliases, usage lists and key identifiers. The path verifier continues to use its explicitly selected inputs and anchors.

Format rule 80 reports `openssl-trusted-certificate-pem` for a complete recognized file. A bounded prefix or an unreadable payload with a trusted-certificate opening marker supplies armor evidence only. A recorded inventory retains the original occurrence and certificate positions for the ordinary [consumer review](#trace-declared-consumers-of-an-inventoried-certificate).

### Inventory public certificates in a PKCS#12 file

```sh
dumbest-security synthetic-pki-file 2026-03-01T00:00:00Z \
  fixtures/synthetic-pkcs12-plain-v1.bin inventory
```

The sealed reader follows X.509 certificate bags in clear DER data safes and skips the contents of key, CRL and secret bags. It bounds traversal to 128 bags and four levels of nested safe contents. A container with encrypted safes produces a version 9 snapshot with `pkcs12_coverage`. The report counts unread encrypted safes beside the certificates from clear safes. A fully encrypted certificate selection can yield zero visible certificates. Recorded inventories attach each count to its original file ordinal. The report carries public certificate metadata and coverage only. Unsupported bag types, malformed containers and containers with neither visible certificates nor encrypted safes are refused.

The X.509 comparison commands refuse selections with unread encrypted safes because missing observations cannot establish a change. The separate path-verification command requires explicitly supplied certificate material.

## Verify a synthetic server certificate path

`synthetic-pki-verify RFC3339 report` validates server authentication offline at the supplied time. Its anonymous input pipe carries one JSON policy line of up to 4 KiB followed by a public certificate bundle within the same 12-item, 64 KiB limits as the inventory. Select the leaf and the trusted roots by zero-based bundle position. Supply a reference DNS name or literal IP address for the certificate's subject alternative names. The verifier uses the locked `rustls-webpki` library with the ring algorithms and takes trust anchors only from the selected positions.

```sh
{
  printf '%s\n' '{"schema_version":1,"leaf":0,"anchors":[2],"server_name":"server.synthetic.invalid"}'
  cat synthetic-chain.pem
} | dumbest-security synthetic-pki-verify 2026-03-01T00:00:00Z report
```

For this example, put the synthetic leaf, intermediate and root in that order. The selected roots must be in-date, self-signed X.509 v3 CAs with certificate signing allowed whenever key usage is present. The verifier refuses root path length and extended key usage extensions because the anchor representation would leave them unenforced. It also refuses roots with critical extensions outside basic constraints, key usage and name constraints. On the chain, WebPKI validates signatures, time, CA constraints, name constraints and server authentication usage. The worker checks certificate signing on intermediates and digital signing on the leaf when key usage is present.

The report contains the observation time, leaf position, revocation status and a fixed validation result. `verified` also returns the selected path from leaf to root. `anchor_rejected`, `path_rejected` and `name_mismatch` identify failed checks. A version 1 policy performs the path and name checks and reports `revocation_checked` as false.

After successful verification, `lineage version.0` and the existing graph queries can follow confirmed `SIGNED_BY` edges for the selected path. Certificates outside that path contribute inventory observations. The graph records synthetic evidence at the supplied time, with partial coverage. Reports and graphs omit certificate names, raw bytes and public keys.

### Check revocation with supplied CRLs

A version 2 policy requires a `crl_sizes` array. Append the DER-encoded certificate revocation lists (CRLs) to the certificate bundle in the same order as the lengths in the array. Supply one to 12 complete CRLs of up to 16 KiB each and 64 KiB in total. The certificate bundle has its own 64 KiB limit.

```sh
root_size=$(wc -c < synthetic-root.crl.der)
issuer_size=$(wc -c < synthetic-intermediate.crl.der)
{
  printf '{"schema_version":2,"leaf":0,"anchors":[2],"server_name":"server.synthetic.invalid","crl_sizes":[%d,%d]}\n' \
    "$root_size" "$issuer_size"
  cat synthetic-chain.pem synthetic-root.crl.der synthetic-intermediate.crl.der
} | dumbest-security synthetic-pki-verify 2026-03-01T00:00:00Z report
```

The check requires a current, correctly signed CRL covering the leaf and each intermediate on the accepted path. Root trust is supplied explicitly. Signers with a Key Usage extension must permit CRL signing. Each supplied list must contain the evaluation time in the interval from `thisUpdate` up to but excluding `nextUpdate`. Each issuer name may appear once. Scoped, indirect and delta lists, duplicate entries and entries dated after publication are refused.

`revoked` means a signed CRL reports revocation during path validation. `revocation_unavailable` means the supplied evidence could not establish the required revocation status, for example when a list is missing, out of date or signed by the wrong key. Both prevent a verified graph. The version 2 policy requires the CRL check throughout validation. Successful graph edges carry the `x509.server-path.crl.v1` evidence rule. The verifier uses the supplied material and evaluation time locally. OCSP, remote CRL distribution points and live trust stores are outside the experiment.

## Verify a synthetic TLS client certificate by workload URI

Policy version 3 selects client authentication and an exact `client_uri`. Use a synthetic leaf with a `clientAuth` extended key usage and a single URI SAN. Supply the trusted roots explicitly by bundle position. The path uses the same WebPKI signature, validity, CA and key usage checks as server verification, with client authentication as the required usage. Unsupported URI name constraints cause refusal of the path.

```sh
{
  printf '%s\n' '{"schema_version":3,"leaf":0,"anchors":[1],"client_uri":"spiffe://workloads.synthetic.invalid/service/example"}'
  cat synthetic-client-and-root.pem
} | dumbest-security synthetic-pki-verify 2026-03-01T00:00:00Z report
```

The reference accepts a `spiffe://` URI with a lowercase DNS-shaped trust domain and a nonempty ASCII workload path. It rejects wildcards, escape sequences, empty or dot path segments, a port, a query and a fragment. Matching is exact and uses the URI SAN on the leaf. The operator supplies the trust domain's roots as part of the policy. Add `crl_sizes` and append the lists to require the [same chain-wide revocation check](#check-revocation-with-supplied-crls). An omitted `crl_sizes` leaves revocation unchecked.

Successful reports carry `usage: tls_client_uri` and the selected path. `name_mismatch` covers a different, absent or ambiguous URI SAN. The verifier evaluates the supplied public certificates at the declared time. Running TLS authentication and proving possession of a private key are outside this workflow.

## Synthetic lineage

`inspect_synthetic_graph` accepts a guarded bundle and a caller-supplied observation second. It runs the parser internally. Each position becomes a separate certificate asset with a version, occurrence and synthetic observation. A matching public key does not merge assets or establish renewal. Each candidate signature yields an inferred SIGNED_BY edge with both observation IDs. A graph may contain several candidates or cycles. Coverage stays partial. The domain validator refuses the resulting graph in catalog mode.

The inclusive final second of certificate validity becomes the exclusive start of the next second in graph-v1. An unrepresentable bound refuses the projection. Integration tests traverse potential impact from a root through a cross-signed CA, exclude a same-name unrelated CA and check expiry on both sides of that boundary. Workers return typed query results.

## Synthetic store and deployment connectors

The inventory distinguishes a missing extended key usage extension from explicit server authentication, client authentication, code signing, email protection, time stamping, OCSP signing and any usage. Unknown purposes contribute only a count. These declarations alone cannot authorize use.

`inspect_synthetic_context` takes the same memory guard, public bundle and observation second as the graph projection, plus one in-memory JSON object. The example uses positions from the six-certificate test bundle.

```json
{"schema_version":1,"stores":[[7,3],[7,1]],"deployments":[[7,0],[8,5]]}
```

Each pair consists of a positive u16 synthetic slot and a zero-based certificate position in that exact bundle. Store slots are resources and deployment slots are workloads in independent namespaces. Both lists are required. The envelope permits 1 to 64 references in 4096 bytes. It rejects repeated pairs per connector, missing positions, unknown fields and malformed values. The caller must keep positions paired with their bundle. There is no persistent identifier or cross-bundle matching.

Each nonempty connector emits a separate partial run. A declared REFERENCES edge records the supplied mapping and the bundle observation. Candidate signature links remain inferred. An expired certificate may still be referenced. Identical SPKI does not transfer deployments. The temporal impact query can follow a candidate signer to a declared consumer without asserting actual trust, live use or network reachability. Only synthetic validation accepts the result.

`synthetic-pki-context RFC3339 impact certificate.0` accepts one JSON header line followed by the corresponding public bundle. For example, with an ephemeral synthetic certificate in `synthetic.pem`:

```sh
{ printf '%s\n' '{"schema_version":1,"stores":[[1,0]],"deployments":[[2,0]]}'; cat synthetic.pem; } |
  dumbest-security synthetic-pki-context 2026-01-01T00:00:00Z impact certificate.0
```

### Trace declared consumers of a verified certificate path

Policy version 4 accepts one `server_name` or one `client_uri` and requires a `references` object containing `stores` and `deployments`. Positions refer to the public bundle in the same sealed input. The reference rules above apply, including the combined limit of 64 declarations. Optional `crl_sizes` makes chain-wide revocation checking mandatory for the verification, using the supplied lists.

```sh
{
  printf '%s\n' '{"schema_version":4,"leaf":0,"anchors":[2],"server_name":"server.synthetic.invalid","references":{"stores":[[7,2]],"deployments":[[7,0]]}}'
  cat synthetic-chain.pem
} | dumbest-security synthetic-pki-verify 2026-03-01T00:00:00Z impact version.2 --as-of 2026-03-01T00:00:00Z
```

This example uses a leaf, intermediate and root, in that order. The confirmed `SIGNED_BY` edges lead from the root to the leaf when querying impact. The declared `REFERENCES` edges lead to `deployment.7` and `store.7` as possible impact. A declaration to another certificate in the same bundle remains attached to its own position, even when it shares a key or issuer with the verified leaf. Reports carry partial coverage and describe the supplied material at the evaluation time. A failed verification produces a status report without a combined graph or snapshot.

### Attribute CRL checks and review a revoked path

Policy version 5 accepts `server_name` or `client_uri`, requires `crl_sizes`, and accepts optional store and deployment declarations. It uses the same offline verification policy and input limits as versions 2 through 4. Each path step records the certificate, issuer and CRL positions, plus `this_update`, `next_update` and any `revoked_at` timestamp in Unix seconds.

```sh
set -o pipefail
root_size=$(wc -c < synthetic-root.crl.der)
issuer_size=$(wc -c < synthetic-intermediate.crl.der)
{
  printf '{"schema_version":5,"leaf":0,"anchors":[2],"server_name":"server.synthetic.invalid","crl_sizes":[%d,%d],"references":{"stores":[[7,2]],"deployments":[[7,0]]}}\n' \
    "$root_size" "$issuer_size"
  cat synthetic-chain.pem synthetic-root.crl.der synthetic-intermediate.crl.der
} | dumbest-security synthetic-pki-verify 2026-03-01T00:00:00Z snapshot |
  dumbest-security from-x509-snapshot revocation
```

A successful check records the CRL used at every step of the verified path. After a revocation refusal, the worker selects one path that meets the certificate, usage and name checks. It independently checks the signatures, issuer bindings, key usage and current windows of the CRLs for that diagnostic path. It exports a diagnosis only when the selected path has complete authenticated CRL coverage and at least one entry records revocation. A revoked intermediate brings the declared consumers of its descendants on that path into review.

The diagnostic snapshot records a refused path and exact revocation observations. Its inventory graph carries candidate signatures and declared references. The direct verifier's lineage and impact queries still require successful verification. Use `revocation` for the diagnostic report, or open the version 4 snapshot with `dumbest-security-desktop --x509-revocation`. Both catalogs accept the snapshot through the existing X.509 collection.

## Inventory certificates at recorded file occurrences

Save a synthetic metadata scan with `scan --record-move-evidence --save`. Select regular files from that capture by occurrence ID and current path. Supply an RFC3339 observation time at whole-second precision, at or after capture completion. The encrypted catalog checks each selected file against its original recorded version before the isolated worker receives approval to read it.

```sh
set -o pipefail
dumbest-security observe-occurrence-certificates DB KEYS domain.synthetic SCAN OBSERVED_AT \
  snapshot -- occ.00000 ./synthetic-leaf.der occ.00001 ./synthetic-chain.pem |
  dumbest-security from-x509-snapshot inventory
```

The worker accepts PEM bundles with an optional PKCS#8 key envelope, single DER certificates, JKS v1 and v2 files and the OpenSSL trusted-certificate, PKCS#7 and PKCS#12 inventories described above, including files with uninformative names. It validates the complete selection before any read and checks every descriptor again before parsing. The full selection is limited to 64 KiB and 12 certificate positions, including repeated certificates. Identical DER within the selection shares one version. A distinct DER certificate with the same encoded public key has its own version. Candidate signing links carry inferred confidence.

For JKS, positions follow the file's entry order and the certificate order inside each protected key entry. The sealed inventory reads public X.509 records and skips the encrypted key payload. A recorded JKS inventory carries redacted certificate attributes and numeric positions. Authentication of the store and trust in its entries require separate evidence. Use the DER or PEM verification inputs below for a verified path.

Use `inventory` in place of `snapshot` for direct output. The version 5 snapshot carries the capture number, completion time, coverage and file ordinals, each with the certificate version positions in file order. The version 9 snapshot also associates unread PKCS#12 safes with their original file. Lineage queries retain every recorded location. `dumbest-security-desktop --x509-snapshot` shows **Certificate sources** and opens the lineage at the selected occurrence. The [existing catalog commands](#save-and-reopen-a-redacted-certificate-report) store and reopen the same snapshot in either backend. Imported snapshots carry the producer's observations.

### Page through a recorded public PEM bundle

Select one recorded file containing ordinary or OpenSSL trusted certificate blocks, with up to 512 blocks in 1 MiB. The same saved file version must pass approval for every page. Each request parses the complete bundle before reporting a page.

```sh
set -o pipefail
dumbest-security observe-occurrence-certificates DB KEYS domain.synthetic SCAN OBSERVED_AT \
  snapshot --bundle-page 12 -- occ.00000 ./synthetic-trust-bundle |
  dumbest-security put-x509 DB KEYS domain.synthetic bundle-page-12
```

Use start positions 0, 12, 24 and so on. The version 11 snapshot includes `recorded_sources.bundle_page` with the zero-based start and total block count. Certificate positions are absolute within the file. Certificate version IDs, duplicate grouping and candidate signing links describe the selected page. Workload review follows saved declarations for its containing file. Store each page under its own report ID and reopen it in the CLI or desktop, including after the source moves.

## Trace certificates in NGINX trust bundles

Archive the [recorded NGINX TLS lineage](catalog.md#link-nginx-tls-directives-to-selected-files) and the [certificate inventory page](#page-through-a-recorded-public-pem-bundle) from the same synthetic capture. The review matches certificate positions to the exact files selected by `ssl_client_certificate`, `ssl_trusted_certificate` or `proxy_ssl_trusted_certificate`. It retains the original block and file positions and follows both the declaring blocks and the workloads declared for those files or their configuration.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"bundle-page-12","references_through":1}' |
  dumbest-security review-nginx-trust-bundle DB KEYS domain.synthetic NGINX_LINEAGE --snapshot |
  dumbest-security from-nginx-trust-bundle-review impact version.0
```

Use `report` for the member positions, authority roles and effective dates. The request accepts `effective_at` and `known_at`. An effective date before the inventory observation withholds the certificate links. The desktop opens the same snapshot with `--nginx-trust-bundle-review`. The report describes the captured directives, while live trust and runtime use require separate evidence.

## Review certificates in Java TLS stores

Save the [Java TLS file report](catalog.md#link-java-tls-options-to-selected-store-files) and the [recorded certificate inventory](#inventory-certificates-at-recorded-file-occurrences) from the same capture. Supply their report IDs to the read-only SQLCipher command. It resolves both reports to their saved scan inside one transaction and links the Java `keyStore` and `trustStore` declarations to the certificate positions from those same files. A properties source retains its own evidence rule and carries `configuration_source: properties` in the Java TLS inventory.

~~~sh
set -o pipefail
dumbest-security review-java-tls-certificates DB KEYS domain.synthetic JAVA_REPORT CERT_REPORT snapshot |
  dumbest-security from-x509-snapshot inventory
~~~

The role report distinguishes selected files, paths outside the selection, deferred values and empty values. It lists certificate positions when JKS or PKCS#12 was observed at the exact selected file. A partial PKCS#12 inventory can supply that format evidence when the earlier format report was inconclusive. The role and the desktop show the count of unread encrypted safes at the file's original ordinal. An inventory claiming encrypted PKCS#12 safes at an ordinal already observed as JKS is refused.

Use `from-x509-snapshot impact version.0` to follow a visible certificate position back to the declared Java workload. When every certificate is unread, query the recorded file resource, such as `file.17.occ.00005`, to reach its declared use. The graph records unread coverage on that file. Open the snapshot with `dumbest-security-desktop --x509-snapshot` to select the file from its role. The graph keeps file membership evidence and declared use on different edges. Both observations are required for an as-of impact query from a certificate to reach the workload. Live TLS use, trust and revocation require separate evidence.

The existing `put-x509` collection in SQLCipher and the isolated PostgreSQL broker archives the redacted snapshot. For a sealed join outside SQLCipher, supply a recorded Java file report and a recorded certificate inventory as two JSON records on an anonymous pipe to `bind-java-tls-certificates snapshot`. Use reports from the same trusted producer and capture. The portable reader checks the capture metadata and occurrence positions. [PostgreSQL replay](postgres.md#review-java-tls-certificates-from-archived-reports)

## Trace catalog workloads from Java TLS certificates

Archive the Java TLS inventory with `put-x509` and attach workload declarations to its original scan with `put-lineage`. The catalog review reads the inventory and the visible declaration receipt in one transaction. It follows declarations for the selected store file and declarations for the launcher configuration that selects it. A certificate in an unrelated file does not create a route to a Java workload, even when it is identical to a certificate in the store.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1}' |
  dumbest-security review-java-tls-workloads DB KEYS domain.synthetic JAVA_X509_RUN --snapshot |
  dumbest-security from-java-tls-workload-review impact version.0
```

Use `report` to see the file roles, certificate positions, unread encrypted safe counts, direct declarations and workloads reached through the configuration. Use `lineage NODE` or `impact NODE` to follow the evidence in the graph. The request accepts `effective_at` and `known_at` as RFC 3339 dates. They default to the later observation time. The knowledge date must include both observations. The effective date controls when the configuration and inventory links can contribute to impact. Before the inventory observation, the report and desktop omit the certificate positions and unread counts. Use `references_through` to pin the catalog attachment cutoff. Issue a new request to evaluate a different date or cutoff.

Open the sealed snapshot with `dumbest-security-desktop --java-tls-workload-review`. The certificate sources view links each active workload to its graph node. These paths describe potential impact based on declarations. [PostgreSQL replay](postgres.md#reopen-java-tls-catalog-workload-reviews)

## Verify a path at recorded file occurrences

Use the same saved capture with `verify-occurrence-certificates`, supplying an ordered selection of single DER certificates or PEM bundles. Give `OBSERVED_AT` in RFC 3339 at whole-second precision, at or after the capture completed. Number the leaf and anchors by their version positions in the recorded inventory for that selection. The example uses position 0 for the leaf and 1 for the root. The command accepts the existing server and TLS client URI policies, including policies with declared store or workload positions. The anonymous input pipe carries the JSON policy line and, when `crl_sizes` is present, the supplied DER CRLs in that order. The worker reads the certificates from the approved file versions.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"leaf":0,"anchors":[1],"server_name":"server.synthetic.invalid"}' |
  dumbest-security verify-occurrence-certificates DB KEYS domain.synthetic SCAN OBSERVED_AT \
    snapshot -- occ.00000 ./synthetic-leaf.der occ.00001 ./synthetic-root.pem |
  dumbest-security from-x509-snapshot lineage occurrence.00000.0
```

The graph node `occurrence.00000.0` denotes certificate position 0 within file ordinal 0 on this snapshot. Use `report` in place of `snapshot` for a status and the original file-position mapping. A verified path contributes confirmed signing links. With policy 5, a revoked path with authenticated CRL attribution can also produce a snapshot, with inferred signing candidates and explicit revocation evidence. Use `from-x509-snapshot revocation` or `dumbest-security-desktop --x509-revocation` to review the recorded locations and affected declarations. Other verification failures can be reviewed using `report`.

Both outcomes use version 6 and preserve the original capture coverage and every selected file position. Both catalogs store the report through their existing X.509 commands. The standalone validity, usage and CRL rules also apply to recorded verification.

For a captured PEM file that contains a PKCS#8 key envelope alongside its certificates, place `--allow-pkcs8-envelope` before the first `--`. The worker accepts one checked envelope per PEM file and passes only the public certificates to path validation. Leaf and anchor positions keep certificate order. The proof retains the combined file's original capture position, which allows a [NGINX](#trace-verified-certificates-through-recorded-nginx-blocks) or [Apache](#trace-a-verified-apache-server-certificate) review to follow the exact configured file. The report describes the certificate path and the declared use. Establishing a matching private key or runtime use requires separate evidence.

### Verify with CRLs from the saved capture

Use policy version 6 and a second `--` to select the CRL files from the same tracked scan. The policy pipe carries just the JSON line. A selected file supplies one complete, direct v2 list in DER or one or more complete PEM `X509 CRL` blocks. The verifier addresses lists in selection order and in PEM block order within each file. The `--allow-pkcs8-envelope` option applies to the certificate selection. The limits are 12 lists across the selection, 16 KiB per original file and 64 KiB across the list files. The certificate selection keeps its own limits.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":6,"leaf":0,"anchors":[1],"server_name":"server.synthetic.invalid"}' |
  dumbest-security verify-occurrence-certificates DB KEYS domain.synthetic SCAN OBSERVED_AT \
    snapshot -- occ.00000 ./synthetic-leaf.der occ.00001 ./synthetic-root.pem \
    -- occ.00002 ./synthetic-issuer.crl |
  dumbest-security from-x509-snapshot revocation
```

The verifier checks every selected version against the catalog and checks each descriptor again after reading. PEM decoding takes place inside the sealed worker. A verified path or attributable revocation produces a version 7 snapshot for one list per file and a version 10 snapshot when a selected file contains several lists. Each check's `list` indexes `recorded_crl_files`, which carries one occurrence ordinal per list. Consecutive entries with the same ordinal identify successive blocks of that file. Use `from-x509-snapshot impact file.1.occ.00002` to trace the list at occurrence 2 in capture 1 to the certificates checked against it and their declared consumers. This dependency describes the recorded verification. The desktop revocation view displays the capture, file and list position for each check. Both catalogs preserve the mapping when the proof is archived and reopened. Workload reviews retain the CRL positions and derive affected workloads from declarations for the certificate files.

### Compare recorded revocation checks across captures

Save two policy 6 proofs with `put-x509` and an exact [recorded certificate comparison](#compare-certificates-at-recorded-file-occurrences) with `put-x509-comparison`. Use the same ordered certificate selections and evaluation times for the comparison and the proofs. Supply the certificate comparison, the earlier proof and the later proof as three compact JSON records from the same trusted catalog producer.

~~~sh
set -o pipefail
{
  dumbest-security get-x509-comparison DB KEYS domain.synthetic CERTIFICATE_PAIR &&
  dumbest-security get-x509 DB KEYS domain.synthetic EARLIER_PROOF &&
  dumbest-security get-x509 DB KEYS domain.synthetic LATER_PROOF
} | dumbest-security compare-x509-revocations
~~~

The report pairs checks when the archived comparison identifies both the checked certificate and its issuer as exact DER matches. Other checks remain visible on their original side. Each row gives the certificate and issuer positions, CRL file ordinal, zero-based position within the file, date window and any recorded revocation time. A serial missing from a later CRL describes that supplied list. Deciding current trust requires a separate evaluation.

Use `--snapshot` to export the bounded comparison to `from-x509-revocation-comparison` or `dumbest-security-desktop --x509-revocation-comparison`. The inputs can also come from the [PostgreSQL X.509 archives](postgres.md#compare-revocation-checks-from-archived-proofs). Replay works after the source files move. To inspect impact, use either saved proof with `from-x509-snapshot impact` and its reported CRL resource `file.CAPTURE.occ.ORDINAL` with a five-digit ordinal.

## Trace declared consumers of an inventoried certificate

Save a [recorded certificate inventory](#inventory-certificates-at-recorded-file-occurrences) with `put-x509` and attach the [workload declarations](catalog.md#store-portable-workload-references) to its original scan. The catalog matches each certificate to the files at its recorded occurrence positions. The review follows declarations attached to those files.

```sh
set -o pipefail
dumbest-security review-x509-workloads DB KEYS domain.synthetic INVENTORY snapshot |
  dumbest-security from-x509-workload-review impact version.0
```

The version 2 review reports `inventory` as its outcome. Its graph uses the observed certificate memberships and the declared file dependencies. Certificate path verification uses the separate [recorded path workflow](#trace-catalog-workloads-from-a-recorded-certificate-path). A partially readable PKCS#12 file retains its unread-safe count. Only files with inventoried certificate positions contribute certificate-to-workload paths.

Use `--known-at` and `--references-through` to replay the same declarations, or send the snapshot to `dumbest-security-desktop --x509-workload-review`. The catalog can replay after the source files move. [PostgreSQL replay](postgres.md#reopen-certificate-workload-reviews)

### Review certificate expiry and declared consumers

Open an inventory or recorded path workload review and choose a whole-second RFC 3339 evaluation time. The `expiry` query reports recorded versions as not yet valid, valid, expiring or expired. `--within-days` sets the warning window and defaults to 30 days.

```sh
set -o pipefail
dumbest-security review-x509-workloads DB KEYS domain.synthetic INVENTORY snapshot |
  dumbest-security from-x509-workload-review expiry 2026-04-01T00:00:00Z --within-days 14
```

The final validity second stays inclusive. The warning includes a currently valid certificate if its first expired second falls at or before the end of the window. Counts group by the recorded certificate version and retain each original file and certificate position separately. The review reports unread encrypted safes and keeps the original bundle-page boundary.

Workload associations use the review's declaration date, knowledge date and attachment cutoff. Changing the expiry date evaluates the recorded validity bounds. It gives no new evidence about future deployment or trust. Use `version.N` with `from-x509-workload-review impact` to follow the saved associations.

Open the **Certificate expiry** tab in the workload review window, or start it with `dumbest-security-desktop --x509-workload-review --expiry`. The desktop starts at the recorded observation time with the 30-day window. It lets you change both inputs and follow a version to its saved impact. The same expiry query and desktop mode accept the [PostgreSQL workload review snapshot](postgres.md#reopen-certificate-workload-reviews).

### Review expiry across pages of one PEM bundle

Export the workload review of each [recorded bundle page](#page-through-a-recorded-public-pem-bundle) from the same trusted catalog capture. Use the same occurrence, observation time, knowledge date and reference cutoff for every page. The command accepts compact, newline-delimited review snapshots in any order through anonymous stdin.

```sh
set -o pipefail
(
  for page in 0 12 24; do
    dumbest-security review-x509-workloads DB KEYS domain.synthetic \
      "bundle-page-$page" snapshot --references-through 1 || exit
  done
) | dumbest-security from-x509-bundle-expiry 2026-04-01T00:00:00Z --within-days 14
```

The report counts positions in the recorded bundle. Each row gives the absolute file position and the page that defines its certificate version ID. Duplicate page starts and conflicting capture or declaration metadata are refused. Partial input reports the missing page starts and position count. The capture's filesystem coverage and the workload reference coverage are reported separately. Use the original page review to follow an individual version to its archived impact.

The same input opens in `dumbest-security-desktop --x509-bundle-expiry` with controls for the evaluation time and warning window. Both readers also accept archived PostgreSQL review pages. Keep the snapshots local. Use the original catalog to establish the origin of the pages supplied to the review.

## Trace catalog workloads from a recorded certificate path

Save a verified or CRL-attributed report with `put-x509`, and attach the [workload declarations](catalog.md#store-portable-workload-references) to the original scan. The local SQLCipher catalog checks the capture and tracked file ordinals in the archived report before retrieving their declarations. The review uses the archived proof and the saved declaration batch, so it remains available after the source files change.

```sh
set -o pipefail
dumbest-security review-x509-workloads DB KEYS domain.synthetic X509_RUN snapshot |
  dumbest-security from-x509-workload-review report
```

Use `report` in place of `snapshot` for the direct summary. The certificate evaluation time also serves as the effective date for workload declarations. `--known-at RFC3339` includes declarations learned later while retaining the same effective date. Starts are inclusive and ends are exclusive. Use `--references-through N` to pin the batch included in the review. The report lists each selected file, its on-path certificate positions and its effective, ended, future and later-observed declarations. For an attributed revocation it reviews the revoked certificate and its descendants along the attributed path.

Run `from-x509-workload-review impact version.0` to follow the selected certificate through the files that contain it to their declared workloads. Workload numbers are scoped to the capture. A bundle reference supports a file-level dependency, with the certificate positions visible in the report. The graph preserves the distinction between the verified certificate membership and the declared workload reference. Open the same snapshot with `dumbest-security-desktop --x509-workload-review` to select a recorded position and explore its lineage or impact.

For a proof with recorded CRL files, `recorded_crl_checks` identifies the exact list files and the checks on the reviewed portion of the path. Pass one of its file IDs to `from-x509-workload-review impact` to follow the list through the checked certificate to the effective workload declarations for its files. The dependency is present for both accepted and CRL-attributed revoked paths. The selected effective date and reference receipt still govern which workloads are reached. In the desktop's **Certificate sources** view, select a CRL file and open **Impact** to follow the same path.

SQLCipher produces the review through a read-only query. The [PostgreSQL broker](postgres.md#reopen-certificate-workload-reviews) also produces the review after an explicit import binds the proof to the matching archived scan. The portable review can be replayed independently through the CLI and desktop. Its input is a report from a trusted producer and it represents the archived evidence at the pinned cutoffs.

## Trace verified certificates through recorded systemd units

Save a [verified path](#verify-a-path-at-recorded-file-occurrences) with `put-x509` and a [systemd file-lineage report](catalog.md#link-systemd-declarations-to-recorded-file-versions) from the same tracked scan. Attach workload declarations to the unit or credential-file ordinals in that scan. The certificate review binds the verified leaf to its exact occurrence in a file reached by a credential directive. It also shows other verified path members in the selected credential files, including their positions within a bundle.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"proof","references_through":1}' |
  dumbest-security review-systemd-certificates DB KEYS domain.synthetic SYSTEMD_REPORT --snapshot |
  dumbest-security from-systemd-certificate-review impact version.0
```

Use the `report` query for the leaf's version and the matched file and certificate positions. Impact traces the certificate through its recorded file and unit to its workload declarations. Direct file consumers also appear. Credential name candidates retain inferred confidence, and the graph keeps certificate verification and workload declarations as separate evidence.

The effective and knowledge dates default to the later observation. Use `effective_at` to replay the view before certificate verification and `references_through` to pin the declaration batch. The review requires a knowledge date that admits both source reports. Use `dumbest-security-desktop --systemd-certificate-review` to open the portable review and select a recorded certificate position. [PostgreSQL replay](postgres.md#review-verified-certificates-for-bound-systemd-reports)

## Trace the verified server certificate of a PostgreSQL configuration

Archive the [PostgreSQL TLS file report](catalog.md#link-postgresql-tls-settings-to-selected-files) and the [verified server path](#verify-a-path-at-recorded-file-occurrences) for the same tracked scan. The server certificate must be the first certificate of the selected `ssl_cert_file`. The two reports are read from the encrypted catalog in one transaction. An inventory without a verified path, a client URI proof, a leaf observed only at a different file position and a proof from a different capture all cause refusal.

```sh
set -o pipefail
dumbest-security review-postgres-tls-certificates DB KEYS domain.synthetic CONFIG_REPORT CERT_REPORT snapshot |
  dumbest-security from-postgres-tls-certificate-review impact version.0
```

Use `report` to see the leaf version, certificate and configuration ordinals, both observation times and the explicit TLS state of the fragment. Use the reported `leaf_version` as the graph query target if the leaf has a different version index. The graph preserves the verified certificate path, the recorded file membership and the separate declared dependency. Use `--as-of` and `--known-at` to evaluate availability at a particular date. Live deployment, the process's effective settings and trust from other clients require separate evidence.

The version 1 review holds the two typed reports. It opens offline with `from-postgres-tls-certificate-review` or `dumbest-security-desktop --postgres-tls-certificate-review`. The [PostgreSQL broker](postgres.md#review-a-postgresql-tls-server-certificate-from-bound-reports) reconstructs the same review from the two bound source reports.

### Trace the client certificate of a libpq service

Archive the [libpq service file report](catalog.md#trace-libpq-service-password-and-tls-files) and a [recorded client URI path](#verify-a-path-at-recorded-file-occurrences) for the same tracked scan. The existing PostgreSQL certificate review opens these reports as a version 2 snapshot. A profile joins the review when its selected `sslcert` occurrence contains the checked leaf as its first certificate. A copy of the certificate at another occurrence qualifies when that occurrence also supplies the first certificate of that file in the same proof.

```sh
set -o pipefail
dumbest-security review-postgres-tls-certificates DB KEYS domain.synthetic SERVICE_REPORT CLIENT_PROOF snapshot |
  dumbest-security from-postgres-tls-certificate-review impact version.0
```

The report lists each matching profile position and the original certificate file occurrence. For a CRL-attributed client revocation it also lists the recorded CRL occurrences available in the proof. Start the impact query at the reported `leaf_version` or at a recorded CRL resource, for example `file.1.occ.00005`. Use the source observations and query dates to inspect the dependency at that point in time. The CRLs in the proof evaluate the client certificate. The service report's `sslcrl` field describes the client's separate server verification settings.

Open the version 2 snapshot with `dumbest-security-desktop --postgres-tls-certificate-review` to select the profile, its certificate file or the checked leaf. The SQLCipher and PostgreSQL readers rebuild the graph from the same versioned snapshot.

## Trace a verified Apache server certificate

Archive the [Apache TLS file report](catalog.md#link-apache-tls-directives-to-selected-files) and the [verified server path](#verify-a-path-at-recorded-file-occurrences) for the same tracked scan. Choose the one-based declaration position in the Apache report. It must identify a selected `SSLCertificateFile`, and the verified leaf must be the first certificate of that exact file occurrence. The catalog reads and checks both source bindings in one transaction.

```sh
set -o pipefail
dumbest-security review-apache-tls-certificate DB KEYS domain.synthetic CONFIG_REPORT CERT_REPORT 1 snapshot |
  dumbest-security from-apache-tls-certificate-review impact version.0
```

The `report` query shows the declaration's scope, the recorded file positions, the leaf version and the verification time. The graph connects verification evidence to file membership and the separate declaration to the Apache workload. Use the reported `leaf_version` to query a proof with a different leaf index. The portable review opens in `dumbest-security-desktop --apache-tls-certificate-review`. The [PostgreSQL broker](postgres.md#review-an-apache-tls-server-certificate-from-bound-reports) supports the same review.

The review lists private-key declarations from the captured Apache fragment separately from the verified certificate. A selected key file contributes a declared dependency from the fragment at its observation time. The report retains the original declaration, scope and file ordinal. Apache scope labels describe the section type, so the review leaves key pairing between virtual hosts unresolved.

## Trace verified certificates through recorded NGINX blocks

Archive a [block-aware NGINX TLS file report](catalog.md#link-nginx-tls-directives-to-selected-files) and a [verified server path](#verify-a-path-at-recorded-file-occurrences) for the same tracked scan. The review requires the verified server leaf at position zero of an occurrence selected by an `ssl_certificate` declaration. It keeps each matching block and declaration position. The catalog reads the two reports and the workload receipt for their shared scan in one transaction.

The same review accepts a recorded [TLS client URI proof](#verify-a-synthetic-tls-client-certificate-by-workload-uri) for the same capture. It binds the verified leaf at position zero to the selected `proxy_ssl_certificate` occurrence and its declaring blocks. The associated `proxy_ssl_certificate_key` and `proxy_ssl_password_file` declarations come from those blocks. The version 2 review carries the client proof separately from the configuration evidence and opens in the existing NGINX certificate viewer. Certificate verification, file declarations and actual runtime use are separate evidence.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"610","references_through":1}' |
  dumbest-security review-nginx-tls-certificates DB KEYS domain.synthetic CONFIG_REPORT --snapshot |
  dumbest-security from-nginx-tls-certificate-review impact version.0
```

Use the `leaf_version` from `report` when the selected leaf is at another bundle index. The graph shows each declaring block and the active workload declarations for the certificate file or its enclosing configuration fragment. A shared certificate can affect several blocks. A declaration to the fragment indicates potential impact on the workload. Inclusion, inheritance, name selection and runtime presentation require separate evidence.

The report includes the private-key and passphrase-file declarations in the blocks that reference the verified certificate. It records unresolved declarations and links selected files to their declaring block and configuration fragment. These dependencies use the configuration observation time. Verified certificate links still require the verification time and evidence for the original certificate file.

Keep `references_through`, `effective_at` and `known_at` to replay the review. By default both dates are the later of the configuration observation and verification dates. An earlier effective date withholds verification links until the verification has occurred. The portable snapshot opens in `dumbest-security-desktop --nginx-tls-certificate-review`. [PostgreSQL review](postgres.md#review-verified-certificates-for-bound-nginx-reports)

### Trace the checked CRL to an NGINX declaration

Save a recorded NGINX configuration with `put-format-lineage` and a policy 6 proof from the same capture with `put-x509`. Select the CRL files when observing the configuration so the report can retain their tracked occurrences. The review follows `ssl_crl` for a checked incoming client and `proxy_ssl_crl` for a checked upstream server. Either an accepted path or a path refused with attributable revocation can supply the check.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"CRL_PROOF"}' |
  dumbest-security review-nginx-crls DB KEYS domain.synthetic NGINX_REPORT --snapshot |
  dumbest-security from-nginx-crl-review report
~~~

Each match identifies the declared file occurrence, the checked certificate and the zero-based list offset within the file. A copy at another occurrence has its own declaration and remains separate. Use the reported CRL file ID with `from-nginx-crl-review impact` to follow the check to its certificate and the NGINX blocks or workload declarations that reference the same file. The graph establishes these links at or after both recorded observations and respects the reference cutoff. Runtime configuration and implicit inheritance require separate evidence.

Open the same snapshot in `dumbest-security-desktop --nginx-crl-review`. Both catalogs can replay the archived sources after the original files move. [PostgreSQL replay](postgres.md#trace-crl-checks-for-bound-nginx-reports)

### Trace the checked CRL to an Apache declaration

Archive the [Apache configuration lineage](catalog.md#link-apache-tls-directives-to-selected-files) and the [recorded revocation proof](#verify-with-crls-from-the-saved-capture) from the same synthetic capture. Select the CRL files when observing the configuration. A TLS client URI check selects `SSLCARevocationFile` declarations. A server check selects `SSLProxyCARevocationFile` declarations.

~~~sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificate_report":"CRL_PROOF","references_through":1}' |
  dumbest-security review-apache-crls DB KEYS domain.synthetic APACHE_REPORT --snapshot |
  dumbest-security from-apache-crl-review report
~~~

The report keeps the directive's position and scope in the captured fragment, including resolution states for unselected and deferred values. A match identifies the exact file occurrence, the certificate checked and the list position within that file. Use the reported CRL file ID with `from-apache-crl-review impact` to follow that check to the certificate and the workloads declared for the configuration or its selected file. The graph requires both observations at the effective date and uses the selected knowledge date and reference cutoff. Runtime use, includes and inheritance require separate evidence.

Open the portable snapshot with `dumbest-security-desktop --apache-crl-review`. The catalog can replay the archived inputs after their source files move. [PostgreSQL replay](postgres.md#trace-crl-checks-for-bound-apache-reports)

## Compare verified NGINX certificates across captures

Select one certificate declaration from each captured configuration and use the recorded X.509 comparison of the exact two proof inputs. The review matches the bundle timestamps, capture positions and certificate evidence before comparing the selected leaves. It distinguishes identical certificates, different certificates with the same encoded public key, and different public keys.

Use two server proofs to compare `ssl_certificate` declarations or two TLS client URI proofs to compare `proxy_ssl_certificate` declarations. The portable client comparison uses version 2 and identifies the verified usage. Its pairing still selects two explicit declarations. The report retains no URI strings, and continuity of a workload identity across captures requires the caller's separate evidence.

```sh
set -o pipefail
cat <<'JSON' | dumbest-security compare-catalog-nginx-tls-certificates DB KEYS domain.synthetic --snapshot |
  dumbest-security from-nginx-tls-certificate-comparison
{
  "schema_version": 1,
  "certificates": "CERTIFICATE_COMPARISON_REPORT",
  "earlier": {
    "configuration": "EARLIER_NGINX_REPORT",
    "review": {"schema_version": 1, "certificate_report": "EARLIER_PROOF", "references_through": 1}
  },
  "later": {
    "configuration": "LATER_NGINX_REPORT",
    "review": {"schema_version": 1, "certificate_report": "LATER_PROOF", "references_through": 2}
  },
  "pairing": {"earlier": 2, "later": 1, "alignment": {"workloads": [{"earlier": 17, "later": 28}]}}
}
JSON
```

`pairing.earlier` and `pairing.later` select one-based declaration positions in the corresponding reports. Each aligned workload must have an active declaration to that configuration fragment, its selected certificate file or both. Unpaired declarations stay on their original side, including when both captures reuse the same workload number. Supply an empty `workloads` list to keep every declaration unpaired. The query requires visible verification and configuration evidence at each review's dates. It reads both configurations, proofs and reference cutoffs under one catalog transaction.

Each endpoint lists the key and passphrase-file declarations from the paired block, using the server or proxy roles for the selected proof usage. With detector rule 75 or newer, the server review also lists the paired block's session ticket key declarations. The comparison shows counts by role and resolution when those counts differ. This includes a change from a declaration selecting the same file as the certificate to one selecting a separate file. Positions are local to each capture. Comparing file identity or private-key material requires separate evidence.

For offline comparison, pipe the recorded certificate comparison, two portable NGINX reviews and the pairing object to `compare-nginx-tls-certificate-reviews --snapshot`, one compact JSON record per line in that order. Open the comparison on the CLI or with `dumbest-security-desktop --nginx-tls-certificate-comparison`. [PostgreSQL comparison](postgres.md#compare-verified-nginx-certificates-from-bound-reports)

### Archive and reopen an NGINX certificate comparison

SQLCipher catalog format 47 supports the same request under a local archive ID. Use `copy` to upgrade an older catalog into a new destination. Save the request above as `nginx-comparison.json` and pipe it into the catalog.

```sh
set -o pipefail
cat nginx-comparison.json |
  dumbest-security put-nginx-tls-certificate-comparison DB KEYS domain.synthetic REVIEW
dumbest-security get-nginx-tls-certificate-comparison DB KEYS domain.synthetic REVIEW |
  dumbest-security from-nginx-tls-certificate-comparison
```

The archive freezes the two scan bindings, declaration and workload alignment, and each endpoint's resolved effective date, knowledge date and workload receipt cutoff. A retry with omitted dates or cutoffs reuses the saved values. Choose another archive ID for a different request. Reopening, `verify` and `copy` rebuild the comparison from the bound catalog records. The export can also open in the offline desktop and contains only portable evidence. [PostgreSQL archive](postgres.md#archive-an-nginx-certificate-comparison)

### Follow declared TLS key files across captures

Save both scans with `--record-move-evidence`. After archiving an NGINX or Apache certificate comparison in SQLCipher, choose a one-based `declared_key_files[].declaration` from each endpoint of the comparison report.

```sh
dumbest-security review-tls-key-file-history DB KEYS domain.synthetic ARCHIVE nginx EARLIER_DECL LATER_DECL
```

Use `apache` for an Apache archive. Both declarations must select files and have the same role. NGINX choices are limited to the paired blocks and the roles applicable to their proof usage. For a server comparison this includes the paired block's session ticket keys when both captures recorded them. Apache choices come from each captured fragment and require the operator to identify the relevant declarations. The query checks exactly those two captures in recorded sequence order and runs after the source files have moved.

`same_recorded_location` compares the recorded locations of the two selections within a shared scan scope. `matching_tag` includes the recorded size or profile change flag and, where available, whether the recorded modification time changed. `different_tag_at_same_path` identifies different object tags at one recorded location. The query reports absent, ambiguous or unavailable matches separately. Filesystem evidence describes the captured location, object and metadata. Establishing a change in key material or runtime use requires independent evidence.

The report contains numeric positions and comparison outcomes. It uses local SQLCipher evidence from the [recorded file history](catalog.md#follow-a-recorded-file-object).

Add `--snapshot` to open the two selected key-file declarations alongside the original certificate comparison in the desktop:

```sh
set -o pipefail
dumbest-security review-tls-key-file-history DB KEYS domain.synthetic ARCHIVE nginx EARLIER_DECL LATER_DECL --snapshot |
  dumbest-security-desktop --tls-key-file-history
```

`from-tls-key-file-history` accepts the same anonymous stdin pipe and reopens the history result. The snapshot decoder checks that the two selections are present in the embedded comparison with the same capture, ordinal and key-file role. The filesystem evidence comes from the SQLCipher catalog that produced the snapshot.

## Save and reopen a redacted certificate report

The `snapshot` query exports a report of at most 8 KiB. It records the evaluation second, bounded certificate metadata and bundle positions. With `synthetic-pki-context` it includes the declared store and deployment positions. Verified reports from `synthetic-pki-verify` include the accepted path positions and CRL-check flag. Standalone inventory, context and server verification use version 1. Client URI verification uses version 2 with the `tls_client_uri` usage and a dedicated lineage evidence rule. Reports with both a verified path and declarations use version 3. Standalone policy 5 exports a version 4 snapshot with detailed CRL evidence for a successful check or an attributed revocation refusal. Recorded inventory uses version 5. Recorded verification uses version 6. Names, URIs, certificate and CRL bytes, serial numbers, raw keys and digests are absent from the exported report.

```sh
set -o pipefail
dumbest-security synthetic-pki-file 2026-03-01T00:00:00Z /ABS/SYNTHETIC-BUNDLE snapshot |
  dumbest-security from-x509-snapshot lineage certificate.0
```

`from-x509-snapshot inventory` returns the redacted certificate fields and any verified path, attached declarations and recorded sources. `dumbest-security-desktop --x509-snapshot` reads the same report from an anonymous pipe in a trusted local Wayland session. Select the issuer version and open **Impact** to follow the recorded path and references. The [encrypted catalog](catalog.md#store-synthetic-x509-reports) and [isolated PostgreSQL broker](postgres.md#synthetic-x509-reports) store the same typed projection and reconstruct its original graph. Reopening checks the recorded evidence and its structure. A fresh cryptographic verification requires the public certificates and trust policy. Use reports from a trusted synthetic producer.

## Compare a certificate request with a certificate

Select one synthetic PKCS#10 request and one synthetic X.509 certificate. Each file may use DER or PEM and is limited to 16 KiB, including any armor. The worker verifies the request signature with its enclosed public key, then compares the DER-encoded SubjectPublicKeyInfo in both files. The report contains the observation time in Unix seconds, the two algorithm labels and `same_encoded_public_key`. Names, key bytes and paths stay in the worker.

```sh
dumbest-security synthetic-pki-request 2026-03-01T00:00:00Z request.pem certificate.pem report
dumbest-security synthetic-pki-request 2026-03-01T00:00:00Z request.pem certificate.pem snapshot |
  dumbest-security from-x509-request-comparison lineage key-version.0
```

The graph gives the request and certificate separate occurrences and versions. Exact encoded matches point to one report-local public key. Distinct encodings produce two key nodes, with the certificate under `key-version.1`. Replay reconstructs the graph from the selected pair's redacted evidence without reopening the files. Issuance, identity approval and certificate trust require separate evidence. Use the [path verifier](#verify-a-synthetic-server-certificate-path) when trust matters.

### Compare a request and certificate from a recorded scan

Save a scan with `scan --record-move-evidence --save`. Select two distinct occurrences from that scan, with the request first and the certificate second. The encrypted catalog checks both path and file-version bindings in one read transaction. The sealed worker reads the pinned files after receiving approval for both versions.

```sh
set -o pipefail
dumbest-security compare-occurrence-x509-request DB KEYS domain.synthetic SCAN OBSERVED_AT snapshot \
  -- REQUEST_OCC REQUEST_PATH CERT_OCC CERT_PATH |
  dumbest-security from-x509-request-comparison lineage key-version.0
```

The version 2 snapshot adds the producer's capture summary and both original ordinals. The graph uses those ordinals in its locators. A saved portable snapshot can be reopened after the files move. The command performs a read-only comparison and returns the snapshot on anonymous stdout. The same reader supports unbound version 1 snapshots.

### Archive and reopen a certificate request comparison

SQLCipher catalog format 46 can archive the comparison under a local ID during the approved file read. Use `copy` to create a format 46 catalog from an older catalog. The archive stores the scan binding, both original ordinals and the redacted version 2 snapshot. An identical result under the same ID succeeds on retry. A comparison with different evidence requires a separate ID.

```sh
set -o pipefail
dumbest-security compare-occurrence-x509-request DB KEYS domain.synthetic SCAN OBSERVED_AT archive REVIEW \
  -- REQUEST_OCC REQUEST_PATH CERT_OCC CERT_PATH
dumbest-security get-x509-request-comparison DB KEYS domain.synthetic REVIEW |
  dumbest-security from-x509-request-comparison report
```

Reopening checks the original tracked scan and both file positions inside the catalog. It works after the source files move. `verify` and `copy` check the same bindings. The reopened snapshot can also be piped to the desktop. To archive a synthetic comparison in a dedicated PostgreSQL database, export it with its exact redacted scan binding. [PostgreSQL import and replay](postgres.md#archive-a-certificate-request-comparison)

### Review the request comparison in the desktop

Pipe a version 1 or 2 comparison to `dumbest-security-desktop --x509-request-comparison` in a trusted local Wayland session. The comparison shows both algorithms, the encoded key match, and each file's locator. Select a file to open its lineage or select a key to inspect the versions it reaches under **Impact**. **Compare request** returns to the comparison. The desktop reads the redacted snapshot and rebuilds the same graph as the CLI.

## Compare two synthetic certificate captures

`synthetic-pki-between` compares two explicitly selected files at strictly increasing, whole-second capture times. Each file accepts a DER certificate, PEM bundle or readable JKS, PKCS#7 or PKCS#12 inventory of up to 12 distinct certificates and 64 KiB. The worker pins and verifies both files before parsing. It groups certificates by identical DER SubjectPublicKeyInfo and pairs identical DER certificates across the two captures.

```sh
dumbest-security synthetic-pki-between 2026-03-01T00:00:00Z /ABS/EARLIER.PEM \
  2026-03-02T00:00:00Z /ABS/LATER.PEM comparison
```

In the graph, two occurrences of identical DER share one certificate version. A distinct certificate with the same encoded public key has its own version and refers to the same report-local public key. Use `impact key-version.0` to trace the certificate versions that use that key. The comparison shows exact certificate matches and certificates observed on only one side within each key group. Both captures carry partial coverage. Renewal by a specific authority, deployment changes, trust and revocation require separate evidence.

```sh
set -o pipefail
dumbest-security synthetic-pki-between 2026-03-01T00:00:00Z /ABS/EARLIER.PEM \
  2026-03-02T00:00:00Z /ABS/LATER.PEM snapshot |
  dumbest-security-desktop --x509-comparison
```

The version 1 comparison carries only redacted certificate inventories and report-local position pairs, within 17 KiB. `from-x509-comparison comparison` reopens the summary. The desktop lets you select a reported public key and inspect its lineage and impact. You can save the same projection in [SQLCipher](catalog.md#store-synthetic-x509-comparisons) or [PostgreSQL](postgres.md#synthetic-x509-comparisons). Reopening verifies the structure and consistency of the recorded matches. A producer with access to the source files supplies the comparison evidence.

## Compare certificates at recorded file occurrences

Save two synthetic scans with `scan --record-move-evidence --save`. Select certificate files or readable JKS or PKCS#12 stores in each capture. Each side accepts up to 12 certificate positions and 64 KiB of input. Choose increasing whole-second RFC3339 evaluation times at or after their respective capture completion times. The recorded captures must also be in chronological order. Point each selection at the same file version and path the catalog observed. An unchanged path selected in both captures is checked against both records and read once. Keep separate paths for changed versions you want to compare later.

```sh
set -o pipefail
dumbest-security compare-occurrence-certificates DB KEYS domain.synthetic \
  EARLIER_SCAN EARLIER_AT LATER_SCAN LATER_AT snapshot \
  -- occ.00000 ./earlier.der occ.00001 ./earlier-chain.pem \
  -- occ.00000 ./later-chain.pem |
  dumbest-security from-x509-comparison comparison
```

Use `comparison` in place of `snapshot` for the direct summary. The worker compares exact DER and encoded public keys while the exported version 2 report carries numeric matches and the original capture and file positions. Identical DER across the two selections shares one certificate version in the graph. Different certificates with the same encoded public key have distinct versions linked to the shared key. Every duplicate certificate position remains available for lineage. Reports describe the selected files and retain partial certificate coverage even when metadata discovery was complete.

Pass the recorded locator, such as `capture.2.occ.00000.certificate.0`, to `from-x509-comparison lineage`. In `dumbest-security-desktop --x509-comparison`, select a public key or open an individual recorded location. The existing comparison collection in either catalog saves and reopens the version 2 report.

### Compare pages from two recorded PEM bundles

Select one recorded PEM file per capture and specify the start of each page. The starts are zero-based and advance in steps of 12. Each bundle can contain up to 512 certificate blocks and occupy up to 1 MiB. The worker checks all blocks in both selected file versions before reporting.

```sh
dumbest-security compare-occurrence-certificates DB KEYS domain.synthetic \
  EARLIER_SCAN EARLIER_AT LATER_SCAN LATER_AT snapshot --bundle-pages 0 240 \
  -- occ.00000 ./earlier-bundle \
  -- occ.00000 ./later-bundle |
  dumbest-security from-x509-comparison lineage capture.2.occ.00000.certificate.240
```

The version 3 snapshot records both page starts and both file totals. Exact DER matches share a version in the graph and retain the absolute position of every recorded occurrence. Match counts and certificates seen on only one side describe the two selected pages. The existing SQLCipher and PostgreSQL comparison collections and the desktop can reopen the snapshot after the source moves.

## Compare declared certificate workloads across captures

Use a saved recorded certificate comparison and one [workload review](#trace-catalog-workloads-from-a-recorded-certificate-path) for each side. Each review must use the same capture, evaluation time, file and certificate positions, and certificate metadata as its comparison endpoint. Use the same ordered selections when verifying both paths and collecting the comparison. The reviews can be generated by SQLCipher or the isolated PostgreSQL broker.

The comparator accepts four compact JSON records on one anonymous pipe. Supply the certificate comparison, the earlier review, the later review and the workload alignment in that order. Pair workload numbers explicitly because they are local to each capture. Each number can occur in one pair. Workloads with known declarations on selected files remain visible when unpaired.

```sh
set -o pipefail
{
  dumbest-security get-x509-comparison DB KEYS domain.synthetic CERTIFICATE_PAIR &&
  dumbest-security review-x509-workloads DB KEYS domain.synthetic EARLIER_PROOF snapshot &&
  dumbest-security review-x509-workloads DB KEYS domain.synthetic LATER_PROOF snapshot &&
  printf '%s\n' '{"workloads":[{"earlier":7,"later":19}]}'
} | dumbest-security compare-x509-workload-reviews --snapshot |
  dumbest-security from-x509-workload-comparison
```

The report keeps the captured files, their certificate positions and the reference and knowledge cutoffs on both sides. For a paired workload with certificate evidence on both sides, it reports identical certificates, positions that appear on one side of the reviewed evidence and different certificates that share an encoded public key. If the path outcome, TLS usage or CRL-check mode changes, or one side lacks a supporting certificate position, the paired row is inconclusive. The underlying reviews remain visible. These are declared file references within the selected evidence. Runtime use and replacement require separate evidence.

Omit `--snapshot` for the direct report. Open a comparison snapshot with `dumbest-security-desktop --x509-workload-comparison` to inspect the paired workloads and their recorded file locations.

## Compare libpq client certificates across captures

Produce a [recorded certificate comparison](#compare-certificates-at-recorded-file-occurrences) and a [libpq client certificate review](#trace-the-client-certificate-of-a-libpq-service) for each capture. Use the same ordered certificate selections and evaluation times in the X.509 comparison and in the two proofs. The sealed comparator validates both capture bindings, file positions and public certificate metadata.

Feed four compact JSON records on an anonymous pipe. Pair profile positions explicitly because a service can move to another position within the configuration. Each position can appear in one pair. Reviewed profiles outside the alignment remain visible as unpaired.

```sh
set -o pipefail
{
  dumbest-security get-x509-comparison DB KEYS domain.synthetic CERTIFICATE_PAIR &&
  dumbest-security review-postgres-tls-certificates DB KEYS domain.synthetic EARLIER_SERVICE EARLIER_PROOF snapshot &&
  dumbest-security review-postgres-tls-certificates DB KEYS domain.synthetic LATER_SERVICE LATER_PROOF snapshot &&
  printf '%s\n' '{"workloads":[{"earlier":1,"later":2}]}'
} | dumbest-security compare-postgres-client-certificate-reviews --snapshot |
  dumbest-security from-postgres-client-certificate-comparison
```

The report classifies the two checked leaves as identical certificates, different certificates sharing an encoded public key, or certificates with different public keys. Each endpoint retains its own verification or attributed revocation outcome, selected certificate files, and profile positions. Omit `--snapshot` for the direct report. Open the same saved comparison with `dumbest-security-desktop --postgres-client-certificate-comparison`. [PostgreSQL replay](postgres.md#compare-libpq-client-certificates-from-bound-reports)

### Archive and reopen a libpq client certificate comparison

Save the recorded X.509 comparison, the two service configuration reports and the two certificate proofs in the catalog first. Supply their catalog IDs and the reviewed profile pairs in a bounded JSON object on anonymous stdin.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"CERTIFICATE_PAIR","earlier":{"configuration":"EARLIER_SERVICE","proof":"EARLIER_PROOF"},"later":{"configuration":"LATER_SERVICE","proof":"LATER_PROOF"},"workloads":[{"earlier":1,"later":2}]}' |
  dumbest-security put-postgres-client-certificate-comparison DB KEYS domain.synthetic ARCHIVE
dumbest-security get-postgres-client-certificate-comparison DB KEYS domain.synthetic ARCHIVE |
  dumbest-security from-postgres-client-certificate-comparison
```

Saving pins the resolved scan IDs alongside the selected reports. Reading verifies the comparison by rebuilding it from those reports and checking the scan IDs in one catalog transaction. The result uses the portable comparison format and can reopen after the original files have moved. Identical retries succeed even if the request lists the same pairs in a different order. A conflicting request for the same archive ID is refused.

The encrypted catalog's `verify` operation also checks these bindings. The archive is supported from SQLite catalog format 43. Use `copy` to upgrade an older catalog. The verified copy keeps the archive and its source reports together. [PostgreSQL archive](postgres.md#compare-libpq-client-certificates-from-bound-reports)

## Compare verified Apache server certificates across captures

Save a [recorded X.509 comparison](#compare-certificates-at-recorded-file-occurrences) for the two ordered captures and archive each Apache configuration and verified server path. Reuse the same selected certificate files, file order and evaluation time at each endpoint. Supply the one-based `SSLCertificateFile` declaration position independently for each configuration.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"CERTIFICATE_PAIR","earlier":{"configuration":"EARLIER_APACHE","proof":"EARLIER_SERVER_PROOF","declaration":1},"later":{"configuration":"LATER_APACHE","proof":"LATER_SERVER_PROOF","declaration":2}}' |
  dumbest-security compare-catalog-apache-tls-certificates DB KEYS domain.synthetic --snapshot |
  dumbest-security from-apache-tls-certificate-comparison
```

The comparison identifies identical certificates, different certificates sharing an encoded public key, or different public keys. Each endpoint keeps the selected declaration, scope, certificate file ordinal and verification time. The catalog reads all source reports in one transaction. Each proof must agree with the recorded X.509 comparison on its date, capture and certificate positions. The saved source reports support replay after files move.

The Apache comparison also shows private-key declarations from each captured fragment and changes in their counts by resolution. A declared key in the selected certificate file is counted separately from a declared key in another file. These counts describe the fragment, where section labels alone do not identify individual virtual hosts across captures.

To compare exported reports offline, pass the recorded X.509 comparison followed by the earlier and later Apache reviews as three compact JSON records on anonymous stdin to `compare-apache-tls-certificate-reviews`. Add `--snapshot` for the portable comparison. Open it with `from-apache-tls-certificate-comparison` or `dumbest-security-desktop --apache-tls-certificate-comparison`. [PostgreSQL replay](postgres.md#compare-apache-server-certificates-from-bound-reports)

Expand **Earlier verified chain** or **Later verified chain** in the desktop to follow the server certificate through the intermediate CAs to the trust anchor. Each step shows locators with the capture, file occurrence and certificate position. The view marks the leaf occurrence selected by the Apache declaration and shows any other recorded occurrences of the same version.

### Archive and reopen an Apache server certificate comparison

In SQLite catalog format 45, use the same request to archive the comparison under a local ID. An identical retry succeeds. A request that changes the selected reports or declarations requires a new ID.

```sh
set -o pipefail
printf '%s\n' '{"schema_version":1,"certificates":"CERTIFICATE_PAIR","earlier":{"configuration":"EARLIER_APACHE","proof":"EARLIER_SERVER_PROOF","declaration":1},"later":{"configuration":"LATER_APACHE","proof":"LATER_SERVER_PROOF","declaration":2}}' |
  dumbest-security put-apache-tls-certificate-comparison DB KEYS domain.synthetic ARCHIVE
dumbest-security get-apache-tls-certificate-comparison DB KEYS domain.synthetic ARCHIVE |
  dumbest-security from-apache-tls-certificate-comparison
```

Reading rebuilds the comparison from the saved source reports and checks both scan IDs in one transaction. It can run after the configuration and certificate files have moved. The portable result can also be opened in the desktop. `verify` checks the same archive bindings, and `copy` upgrades an older catalog or preserves the archive and its sources in a verified copy. [PostgreSQL archive](postgres.md#archive-an-apache-server-certificate-comparison)

## Compare Java TLS workloads across captures

Produce a [recorded certificate comparison](#compare-certificates-at-recorded-file-occurrences) for the two captures. Reuse its original file selections and observation times for each [Java TLS workload review](#trace-catalog-workloads-from-java-tls-certificates). The sealed reader checks both endpoints against the certificate comparison, including the capture, certificate metadata and ordered file positions.

```sh
set -o pipefail
{
  dumbest-security get-x509-comparison DB KEYS domain.synthetic CERTIFICATE_PAIR &&
  printf '%s\n' '{"schema_version":1,"references_through":1}' |
    dumbest-security review-java-tls-workloads DB KEYS domain.synthetic EARLIER_RUN --snapshot &&
  printf '%s\n' '{"schema_version":1,"references_through":2}' |
    dumbest-security review-java-tls-workloads DB KEYS domain.synthetic LATER_RUN --snapshot &&
  printf '%s\n' '{"workloads":[{"earlier":11,"later":19}],"files":[{"earlier":1,"later":2}]}'
} | dumbest-security compare-java-tls-workload-reviews --snapshot |
  dumbest-security from-java-tls-workload-comparison
```

The fourth record supplies one-to-one pairs of workload numbers and selected store ordinals. Both identifiers are capture-local. Pair files after reviewing their correspondence, even when their ordinals happen to match. An empty `files` array leaves the selections unaligned. When a role changes to a file paired with a different earlier selection, the report shows the change and its supporting file pairs.

Each role has its own certificate comparison when both inventories are effective and have public certificates in the selected store. The report shows identical DER, observed versions on either side, and different certificates that share an encoded public key. Workload rows show active, ended and future direct declarations alongside routes through the configuration at each original cutoff. Known workloads outside the alignment remain visible as unpaired. The evidence describes declarations and public certificates observed in the selected files. Runtime use requires separate evidence.

Omit `--snapshot` to print the report directly. Open the sealed comparison with `dumbest-security-desktop --java-tls-workload-comparison` to inspect file pairs, certificate changes and both sets of declarations. [PostgreSQL replay](postgres.md#compare-java-tls-workloads-from-postgresql-archives)

After saving the comparison, use `replay-java-tls-workload-comparison` to check the archive against the recorded inventories, declarations and X.509 comparison in the catalog. The verification checks stored evidence and preserves the documented review scope. [SQLCipher archive](catalog.md#store-java-tls-workload-comparisons) · [PostgreSQL archive](postgres.md#store-java-tls-workload-comparisons)
