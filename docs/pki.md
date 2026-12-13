# Public certificate experiment

The separate Rust crate ds-pki operates on bytes already resident in a worker sealed by the offline guard and the memory-only filter. It has no reader, import command, trust store or database capability. It is not linked into the scanner. Only synthetic tests exercise it.

- Accept one DER certificate or a strict PEM certificate bundle, at most 12 entries, 16 KiB per decoded object and 64 KiB of input. Refuse mixed labels, trailing data, duplicate certificates and duplicate extensions. Limit extension and subject alternative name counts.
- Project key algorithm family, CA flag, key usage bits, SAN count, validity bounds, explicit evaluation time status and unsupported critical extensions. Certificate validity includes the final second under RFC 5280. No ambient clock, subject, issuer name, serial, SAN strings, raw key or digest leaves the worker.
- Signature candidates require identical encoded issuer and subject names plus local signature verification. Multiple candidates remain visible. Exact SubjectPublicKeyInfo matches refer to bundle indexes only. Neither indicates actual deployment, chain trust, revocation status, path authorization or ownership. Unsupported signature algorithms can yield no match.
- A separate DER CSR check reports the algorithm only after verifying the request's signature. It makes no issuance assertion.

Run `cargo test --offline --locked -p ds-pki --test certificates`. rcgen generates ephemeral synthetic keys and certificates before sealing. Tests cover cross-signing, a same-name unrelated CA, renewal, expiry boundaries, modified CSR, duplicate and mixed bundles, every truncated prefix of a generated leaf and output redaction. Parsing uses x509-parser and signature verification uses ring. Full path validation, larger adversarial corpora and an independently reviewed worker transport remain open.

## Synthetic lineage

`inspect_synthetic_graph` accepts a guarded bundle and a caller-supplied observation second. It runs the parser internally. Each position becomes a separate certificate asset with a version, occurrence and synthetic observation. A matching public key does not merge assets or establish renewal. Each candidate signature yields an inferred SIGNED_BY edge with both observation IDs. A graph may contain several candidates or cycles. Coverage stays partial. The domain validator refuses the resulting graph in catalog mode.

The inclusive final second of certificate validity becomes the exclusive start of the next second in graph-v1. An unrepresentable bound refuses the projection. Integration tests traverse potential impact from a root through a cross-signed CA, exclude a same-name unrelated CA and check expiry on both sides of that boundary. The projection stays within the sealed test process.
