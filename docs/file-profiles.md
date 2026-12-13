# File Profile Registry v2 (Rust draft)

The registry recognizes common names, suffixes, extensions and path components. It is not a list of places to scan automatically, and it is not an allowlist limiting future content detection. Every scan still requires explicit authorized paths and the mandatory offline guard.

| Profile | Typical names / formats | Proposed parser family |
|---|---|---|
| dotenv | .env, .env.local, app.env | delimited text |
| credential-config | .pgpass, .netrc, .npmrc, .git-credentials, .pypirc | format-specific config |
| provider-config | .aws/credentials, .docker/config.json, .kube/config, credentials.json | structured/config-specific |
| password-notes | passwords.txt, credentials.csv, secrets.txt | bounded generic text |
| keepass | .kdbx, .kdb | explicit authorized vault unlock |
| ssh-config / ssh-public / ssh-private | ssh config, authorized_keys, known_hosts, id_ed25519, .pub, .ppk | SSH parsers |
| certificate / crypto-material | .crt, .cer, .pem, .der, .csr, .crl, .p7b | certificate/key parsing |
| key-material | .key, .pk8, .keytab | key metadata only |
| keystore | .p12, .pfx, .jks, .jceks, .keystore, .truststore | container metadata |
| openpgp | .gpg, .pgp, .asc, pubring.kbx | OpenPGP metadata |
| encrypted-file | .age, .enc, .sops.yaml | opaque until explicit safe handling |
| deployment | Compose, Dockerfile, systemd units, .tfvars, .tfstate | static references |
| vpn-config | .ovpn, WireGuard configuration, .mobileconfig | config-specific |
| structured-config | JSON, YAML, TOML, INI, XML, conf, properties | bounded config parsing |
| database / archive | SQLite/DB, ZIP/TAR/GZ, backup formats | deferred, no implicit open/decompression |

The canonical registry is crates/discovery/src/profiles.rs. The table is illustrative; the native CLI `profiles` lists the full registry in JSON, including priorities and planned parser families. Stable profile IDs and registry version accompany each inventory report. Exact contextual path suffix wins over exact name, then prefix/suffix and extension. Paths are matched by components; case-insensitive ASCII filename hints do not imply file identity. Version 2 applies ASCII patterns to native path bytes, including names with invalid UTF-8. Version 1 coverage remains readable. Comparisons across registry versions are refused. Names are evidence of a candidate only, never proof of a secret, certificate, or private key.

## Coverage and schema

Draft Rust inventory report schema version 2 records profile_registry_version, profile_id for each candidate and counts of regular-file visits and unmatched visits. Counts are visits, not distinct files, when scopes overlap; candidates are deduplicated by path. Existing in-memory SQL drafts were updated before release. No persistent v1 Rust database exists as a supported product; migration for any future shipped version must be explicit. Graph-v1 contract is unchanged. FilenameOnly evidence includes path-pattern hints.

All regular files in authorized scope are considered for metadata classification; an unmatched file is not declared safe. No contents are opened by the scanner at present. High/normal/deferred priority is a future parser scheduling hint, not a severity or proof of exposure. Generic configuration formats can yield many false positives. Archive/database/container parsing and encrypted content remain disabled pending isolation, authorization and resource limits.

## Target design

1. Metadata routing by known profiles.
2. Bounded safe format detection (magic/header, encoding and structured parsing) independent of extension.
3. Generic offline content detection for supported unknown text files, under explicit content-scan scope; no remote verification.
4. Redacted observation with rule/version and evidence level; reference resolution and graph validation.
5. Coverage report records unsupported formats, opaque files, parser limits and errors instead of claiming complete secret detection.

All content-reading code and adapters must be Rust-first and meet ADR-006/007 isolation gates before enablement. Synthetic Rust tests cover the routing rules.

## Isolated format experiment

The separate Rust formats module accepts at most 8 KiB of already resident synthetic bytes. Its API requires a MemoryGuard issued after the network filter and a second Seccomp filter with a default deny action. The standalone formats test uses bounded byte fixtures, including malformed objects, label-only JSON and assignment hints, ambiguous text, binary magic and armor markers. It checks refusal of file opening and socket creation. This experiment has no input path in the CLI.

A header does not establish a valid container, key or certificate. JSON hints include nested arrays and objects. Reject duplicate keys, trailing input, depth over 16, keys over 256 bytes, maps over 128 entries and arrays over 256 elements. A refused JSON document carries no field hint. Version 3 adds bounded YAML and TOML subsets selected by syntax. The YAML event parser refuses tags, directives, anchors, aliases, merges, compound keys, duplicate keys and additional documents. TOML uses the parser and Serde visitor with conservative complexity limits. Simple assignments remain ambiguous. Sectioned INI, ambiguous mixed syntax, non-UTF-8 encodings, archive expansion, unlock, value verification and template execution remain unsupported. The standard library hash seed is initialized before sealing so parsing requires no getrandom syscall. No claim about precision or recall on real data. The computation profile permits no read, write, open, mmap, socket or exec call. The computation and PostgreSQL workers limit address space to 256 MiB, CPU time to 10 seconds and wall time to at most 15 seconds. The scanner still uses cooperative deadlines. Reviewed input transfer, output projection and validation under memory pressure remain prerequisites for an actual content worker.

Run `cargo bench --offline --locked -p ds-discovery --bench formats` for the label experiment. A sealed child compares the four confusion counts to an explicit oracle for each of 10,000 batches. Only exit status is observed. Timing includes startup. On the original 14 fixtures, rule v3 addresses the YAML and access_token misses. One documentation false positive remains. A separate set of 16 additional examples has one false positive and two misses. The corpus is too small to estimate real-world accuracy.

## Stable directory checks and candidate budgets

Before returning observations for a directory, the Linux walker looks the directory up again under the verified parent (or from the original root path) and compares the device, inode, modification time and change time. A mismatch or failed lookup discards the candidates collected in that subtree, stops enumeration and marks coverage partial. Counts still include attempted visits. This check can miss changes between checks, changes on filesystems with coarse timestamps and in-place changes to file contents. A scan is never an atomic filesystem snapshot.

`scan --max-candidates N` bounds distinct routed paths independently of entry, time, depth, logical length and memory budgets. Reaching the limit exactly is allowed. A further distinct match stops traversal and sets `budget_exhausted`. The catalog and transport modes cap this budget at 19,999 to leave one graph slot for the source. A partial result can be saved with exit code 2. Directory enumeration order is filesystem dependent. Never use a partial subset to infer which paths disappeared.
