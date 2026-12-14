# Public certificate experiment

The Rust crate ds-pki operates in sealed synthetic workers. `dumbest-security synthetic-pki RFC3339 QUERY` accepts a caller-supplied public bundle over an anonymous stdin pipe. It binds the projected graph to the same local queries as `demo`. The scanner does not call the parser while walking a source. The PKI worker opens no trust store or database.

- Accept one DER certificate or a strict PEM certificate bundle, at most 12 entries, 16 KiB per decoded object and 64 KiB of input. Refuse mixed labels, trailing data, duplicate certificates and duplicate extensions. Limit extension and subject alternative name counts.
- Project key algorithm family, CA flag, key usage bits, SAN count, validity bounds, explicit evaluation time status and unsupported critical extensions. Certificate validity includes the final second under RFC 5280. No ambient clock, subject, issuer name, serial, SAN strings, raw key or digest leaves the worker.
- Signature candidates require identical encoded issuer and subject names plus local signature verification. Multiple candidates remain visible. Exact SubjectPublicKeyInfo matches refer to bundle indexes only. Neither indicates actual deployment, chain trust, revocation status, path authorization or ownership. Unsupported signature algorithms can yield no match.
- A separate DER CSR check reports the algorithm only after verifying the request's signature. It makes no issuance assertion.

Run `cargo test --offline --locked -p ds-pki --test certificates`. rcgen generates ephemeral synthetic keys and certificates before sealing. Tests cover cross-signing, a same-name unrelated CA, renewal, expiry boundaries, modified CSR, duplicate and mixed bundles, every truncated prefix of a generated leaf and output redaction. Parsing uses x509-parser and signature verification uses ring. Full path validation, larger adversarial corpora and an independently reviewed worker transport remain open.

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
