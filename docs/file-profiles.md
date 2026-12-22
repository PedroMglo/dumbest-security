# File Profile Registry

The registry recognizes common names, suffixes, extensions and path components. It is not a list of places to scan automatically, and it is not an allowlist limiting future content detection. Every scan still requires explicit authorized paths and the mandatory offline guard.

| Profile | Typical names / formats | Proposed parser family |
|---|---|---|
| dotenv | .env, .env.local, app.env | delimited text |
| credential-config | .pgpass, .netrc, .npmrc, .git-credentials, .pypirc | format-specific config |
| provider-config | .aws/credentials, .aws/config, .docker/config.json, .kube/config, credentials.json | structured/config-specific |
| password-notes | passwords.txt, credentials.csv, secrets.txt | bounded generic text |
| keepass | .kdbx, .kdb | bounded KDBX outer header, explicit synthetic inventory for [KDBX 4](vault-snapshots.md#read-a-synthetic-keepass-inventory) and [KDBX 3.1](vault-snapshots.md#read-a-synthetic-kdbx-31-inventory) |
| ssh-config / ssh-public / ssh-private | SSH configuration and drop-ins, authorized_keys, known_hosts, id_ed25519, .pub, .ppk | SSH parsers |
| certificate / crypto-material | .crt, .cer, .pem, .der, .csr | certificate/key parsing |
| x509-revocation-list | .crl | X.509 revocation list |
| ssh-revocation-list | .krl | OpenSSH revocation-list header |
| pkcs7-bundle | .p7b, .p7c | PKCS#7 certificate-bundle parsing |
| key-material | .key, .pk8, .keytab | key metadata only |
| keystore | .p12, .pfx, .jks, .jceks, .keystore, .truststore | container metadata |
| openpgp | .gpg, .pgp, .asc, pubring.kbx, .key in private-keys-v1.d | OpenPGP metadata |
| encrypted-file | .age, .enc, .sops.yaml | filename hint for encrypted files |
| deployment | Compose, Dockerfile, systemd units, .tfvars, .tfstate | static references |
| vpn-config | .ovpn, .conf in OpenVPN or WireGuard configuration directories, .mobileconfig | config-specific |
| networkmanager-connection | .nmconnection | NetworkManager keyfile |
| structured-config | JSON, YAML, TOML, INI, XML, conf, properties | bounded config parsing |
| database / archive | SQLite/DB, ZIP/TAR/GZ, backup formats | deferred, no implicit open/decompression |

The canonical registry is in `crates/discovery/src/profiles.rs`. The table is illustrative. The native CLI `profiles` lists the selected rules in JSON, including priorities and planned parser families. Each rule group records the version that introduced it. The scanner, watcher and sealed filename observations use the same registry. Stable profile IDs and the registry version accompany each report.

The registry checks exact contextual paths first, followed by contextual extensions, exact names, prefixes and suffixes, and general extensions. Contextual extensions match the immediate parent directory by its final path components. Directory matches are case sensitive. Names and extensions use ASCII folding on native bytes, including names with invalid UTF-8. Version 1 coverage is readable. Versions 2 through 8 can be selected for new scans. Catalog queries with rules that differ between captures withhold cross-version comparisons when the result depends on comparable filename coverage.

## Select a registry version

Version 8 is the default. It assigns dedicated profiles to X.509 CRL, OpenSSH KRL and PKCS#7 bundle filenames. An occurrence review, a saved-plan readiness query or an explicit pending-format observation can select one of these profiles with `--profile`. The sealed reader detects the actual content of a selected file independently of its naming hint. Use `--profile-registry 7` for a new scan with the previous filename rules.

Version 7 added the `networkmanager-connection` filename profile for `.nmconnection` files. Use `--profile networkmanager-connection` in occurrence reviews and saved-plan readiness queries to select the candidates. The [sealed detector](#detect-networkmanager-connection-profiles) checks the selected content independently of the filename. A [saved partition plan](catalog.md#review-a-saved-partition-plan) uses its authenticated registry on resume or review.

Version 6 added the `vpn-config` profile for `.conf` files directly inside `wireguard`, `openvpn`, `openvpn/client` or `openvpn/server`. The sealed content worker checks whether a selected file contains OpenVPN, WireGuard or another format. Use `--profile-registry 6` or `--profile-registry 5` when starting an independent scan that needs the corresponding earlier filename rules.

Version 5 added filename evidence for OpenSSH configuration fragments, container configuration fragments and Docker daemon configuration. A `.key` file immediately inside `private-keys-v1.d` receives the OpenPGP profile. For example, `ssh/ssh_config.d/01.conf` receives `ssh-config`. The same basename under `ssh/ssh_config.d/nested` matches the general configuration profile. The rules apply to explicitly selected scan scopes.

Version 4 uses the same filename rules as version 3 and retains eligible files with unrecognized names. Version 3 added filename evidence for `.vault-token`, contextual Maven, Gradle and pip settings, container and Helm registry configuration, `.ssh/identity`, `.spki`, `.gitconfig` and `ansible.cfg`. Use `--profile-registry 4` when reproducing a version 4 capture or extending a file history with comparable filename rules.

```sh
dumbest-security profiles --profile-registry 2
dumbest-security scan --summary --profile-registry 2 -- "$synthetic_root"
dumbest-security watch 15 "$synthetic_root" --profile-registry 2
dumbest-security synthetic-format-files 2026-03-01T00:00:00Z \
  --profile-registry 2 -- "$synthetic_file"
```

`--profile-registry` also works with `scan --save`, `scan --snapshot` and `synthetic-format-tree`. On the sealed format commands it enables filename observations and selects their version. Content detection still examines every selected sample within the existing limits. The registry is compiled into the binary. Extending it adds a typed group of rules in a new version while retaining the rules for earlier selectable versions. Previously saved reports keep their original version and profile evidence.

### Inventory unprofiled files

The default inventory retains every eligible regular file in the requested scope, within the scan budgets. Files that match a naming rule retain that profile. The remaining files receive the `unprofiled-file` label and a metadata observation. This applies to watch updates, encrypted scans and portable scan snapshots.

```sh
dumbest-security scan --summary -- "$synthetic_root"
dumbest-security scan --summary --record-move-evidence \
  --save DB KEYS domain.synthetic RUN -- "$synthetic_root"
dumbest-security catalog DB KEYS domain.synthetic RUN --profile unprofiled-file
set -o pipefail
dumbest-security scan --snapshot -- "$synthetic_root" |
  dumbest-security from-snapshot catalog --profile unprofiled-file
```

The version 2 coverage summary includes `unprofiled_candidates`, a count of retained distinct files without a name profile. `unmatched_regular_file_visits` continues to count visits to such files, including repeated visits when scopes overlap. The profile query gives the occurrence IDs and their recorded metadata observations. Pass the page's `next_after_id` after the profile label to continue. Use the [verified occurrence workflow](catalog.md#observe-format-before-declaring-an-identity) to read an explicitly selected file within the sealed worker's size limit and consider its evidence before assigning an identity. On `synthetic-format-files` and `synthetic-format-tree`, registries 4 and later record a null filename profile for an unmatched path and classify its content independently.

Use `--profile-registry 3` to reproduce a version 3 inventory for a comparison that requires the original registry. Candidate and retained path budgets apply to both profiled and unprofiled files from version 4 onward. A scan that reaches a budget reports partial coverage.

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

The format worker accepts at most 8 KiB. `printf '%s\n' '{"token":"synthetic"}' | dumbest-security synthetic-format` returns the format, rule version and credential field observations. It requires an anonymous pipe and installs Seccomp, a Landlock ruleset with no filesystem exceptions and resource limits before reading it. The standalone test also exercises a computation-only filter with in-memory synthetic data. Output contains no values or raw field names.

A header does not establish a valid container, key or certificate. JSON hints include nested arrays and objects. Reject duplicate keys, trailing input, depth over 16, keys over 256 bytes, maps over 128 entries and arrays over 256 elements. A refused document carries no field hint. Version 3 added bounded YAML and TOML subsets selected by syntax. The YAML event parser refuses tags, directives, anchors, aliases, merges, compound keys, duplicate keys and additional documents. Version 4 also recognizes a strict sectioned INI subset with simple labels, one-line values and case-insensitive duplicate checks. Valid TOML takes precedence in ambiguous sectioned files. Simple assignments remain a generic hint. Version 5 decodes UTF-16LE and UTF-16BE with a byte-order mark and classifies invalid encodings as opaque. The computation and PostgreSQL workers limit address space to 256 MiB, CPU time to 10 seconds and wall time to at most 15 seconds. The scanner uses cooperative deadlines. Production content access, archive expansion and vault unlock remain subject to the isolation and review gates.

### Recognize JSON arrays across line breaks

Rule version 24 checks a complete JSON array before interpreting a bracketed first line as a TOML or INI section. An array whose first element is itself an array can therefore carry credential-field evidence from its later elements. A JSON visitor limit reports `document-limit`. A JSON syntax rejection lets the worker check for a valid sectioned configuration. Earlier reports replay the evidence recorded by their original detector version.

### Find documents that reached a parser limit

Rule version 16 records `document-limit` when a structured parser reaches a bound such as nesting depth, key length or collection size. This applies to limits enforced by the JSON, YAML and TOML visitors and to the TOML preflight rule and sectioned INI limits. Invalid and unsupported syntax still yield `malformed` when syntax or a parser restriction stops interpretation first. A document that reaches a limit may also contain syntax errors beyond the point where the parser stopped.

The worker discards all structured credential field observations for a document it could not finish interpreting. Independent lexical observations can still describe text that matches a supported credential shape. The label is available on whole-file samples and is distinct from an oversized file counted by directory coverage or a prefix-only observation. Existing reports retain the rule versions and labels originally recorded.

```sh
set -o pipefail
dumbest-security synthetic-format-files 2026-03-01T00:00:00Z -- "$synthetic_file" |
  dumbest-security from-format-snapshot find-evidence document-limit
```

The overview counts these observations by label. The CLI and native desktop can filter the affected samples in a new capture or in a capture reopened from a catalog.

### OpenPGP and GnuPG headers

Rule version 6 recognizes detached signature and cleartext-signed message armor in addition to public key and message armor. Private key armor has its own format label. The worker only checks the first armor line. [OpenPGP ASCII armor](https://www.rfc-editor.org/rfc/rfc9580.html#section-6.2) defines these headers.

Binary hints cover a leading version 4 or 6 primary public or secret key packet with a complete, definite body length within the sample. The worker checks the key header, a known algorithm identifier and the bounds of the version 6 public material. Partial and indeterminate lengths, truncated packets, unknown algorithms and other packet versions yield no binary key hint. The check stops at the leading packet and leaves cryptographic material uninterpreted. [OpenPGP packet framing](https://www.rfc-editor.org/rfc/rfc9580.html#section-4.2) and [key packet fields](https://www.rfc-editor.org/rfc/rfc9580.html#section-5.5) define the layout.

The GnuPG Keybox hint checks the 32-byte first blob with type and version 1 and `KBXf` at offset 8. The worker examines only that blob's header. A separate [sealed inventory](openpgp.md#read-a-synthetic-keybox-copy) checks public OpenPGP records from an explicitly supplied copy. [GnuPG Keybox format](https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.4.9/kbx/keybox-blob.c).

These observations have partial coverage. They carry the format and sample position. Use the separate [sealed OpenPGP inventory](openpgp.md) for syntactically supported public-key packet observations. Saved rule-version 5 snapshots retain their original format labels and `format.v5` evidence on read. Newly added labels require version 6.

### Credential field value observations

Rule version 7 describes the values of recognized credential fields in JSON, YAML, TOML, INI and simple assignments. The existing field-name hint still indicates that at least one recognized label appeared. A sample can contribute multiple kinds, once per kind.

| Kind | Observation | Snapshot bit |
|---|---|---:|
| `empty` | Null in JSON or plain YAML, an empty string, or whitespace alone | 1 |
| `reference` | A string shaped like `${VARIABLE}` | 2 |
| `literal` | A nonempty string or simple assignment without recognized expression markers | 4 |
| `unclassified` | A container, non-string scalar, unsupported expression or ambiguous assignment | 8 |

In structured formats, the parser checks the decoded scalar. Numeric and boolean values are unclassified. A field holding an object or array is also unclassified, and a nested object can contribute its own recognized field names. For line-oriented formats, the parser accepts simple tokens or uncomplicated quoted spans and marks ambiguous comments, escaping and unquoted phrases as unclassified. The results depend only on the supplied syntax. A literal can be a placeholder. Credential validity and access require separate evidence.

The direct hint lists kinds by name. Snapshots from rule version 7 onward store one compact `credential_value_kinds` mask per sample, in the same order as `samples`. Zero means no recognized field. The reader checks the array length, mask bits and agreement with the field-hint bit. Saved snapshots retain their original projections and graph rule IDs. `overview` counts how many samples contributed each kind.

### PostgreSQL password files and netrc

Rule version 8 recognizes `.pgpass` and `.netrc` syntax from the supplied bytes, including files with no extension. Each file can contribute up to 64 records within the existing 8 KiB sample budget. Output carries the format and the presence of empty or literal credential fields. A password such as `${VARIABLE}` in either grammar is literal text. Hostnames, socket paths, selectors, account names and credential values stay inside the sealed worker.

For `.pgpass`, every nonblank, noncomment line must contain the four selectors and a password field. The detector accepts wildcard selectors, numeric ports from 1 to 65535, hostnames, escaped IPv6 addresses and absolute socket-directory selectors. A backslash can escape a colon or another backslash. An empty fifth field contributes `empty`. Spaces in that field remain part of the observed literal. [PostgreSQL password file format](https://www.postgresql.org/docs/18/libpq-pgpass.html).

For `.netrc`, the detector accepts `machine` records and one final `default` record. It reads `login`, `password` and `account` directives across lines, including quoted values. `password` and `account` contribute credential field evidence. Comment lines and macro bodies are skipped. A macro needs a name and a blank line terminator. Duplicate directives, unsupported escapes and incomplete records prevent recognition of the sample as `.netrc`. [curl netrc format](https://curl.se/libcurl/c/CURLOPT_NETRC.html#Fileformat), [OpenBSD ftp netrc directives](https://man.openbsd.org/ftp.1#THE_.netrc_FILE).

These observations describe file syntax. Client selection, permission eligibility and authentication require separate evidence. A login-only `.netrc` can produce a format observation without a credential field hint.

### Recognize HTTP credential URL lists

Rule version 50 recognizes whole files with one HTTP(S) credential URL per line as `http-credential-url-list`. This is the URL-list shape written by Git's `credential-store` for HTTP(S) entries. Recognition works without a filename match and records syntax evidence. Workload attribution uses separate catalog declarations.

The worker checks up to 64 rows within the 8 KiB sample budget. Each row needs a username, a password separator and a checked host, with optional port and path. An empty password and a populated password contribute distinct evidence. Comments, blank rows, other schemes, malformed escapes and percent-encoded control characters prevent the whole-file label. The offline worker keeps all URL components local and returns only the format and evidence labels.

```sh
set -o pipefail
dumbest-security synthetic-format-file "$synthetic_credential_list" --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence http-credential-url-list credential-value-literal
```

Use the same labels to [review verified observations](catalog.md#observe-format-evidence-at-a-recorded-occurrence) or [trace declared consumers](catalog.md#evaluate-all-declared-consumers-in-a-capture) for files that have already been bound to a workload in the catalog.

### Recognize Git credential configuration

Rule version 51 recognizes Git configuration fragments containing `credential.helper` declarations as `git-credential-config`. The worker examines a complete UTF-8 sample of up to 8 KiB and 256 lines, with at most 128 helper declarations. A supported literal `store --file PATH` or `store --file=PATH` contributes `credential-value-reference`. The supported path syntax includes ordinary absolute and relative paths and single-quoted spaces. Commands and includes remain inert.

Rule version 63 also recognizes inline Git authentication settings, including in extensionless files without helper declarations. It checks `http.extraHeader` for `Authorization` and `Proxy-Authorization` fields and named remotes' `url` and `pushurl` for explicit HTTP(S) username and password positions. A Basic or Bearer value with the supported token shape contributes literal evidence. An explicitly empty authorization field or URL password contributes empty evidence. Other authorization value shapes contribute unclassified evidence. These labels describe the captured syntax. The worker keeps header values, URL components and subsection text local.

Use the `git-credential-config` and `credential-value-literal` labels together in the [recorded occurrence review](catalog.md#observe-format-evidence-at-a-recorded-occurrence) to find matching files in a capture. Older snapshots retain the evidence allowed by their detector version.

The [Git credential file lineage report](catalog.md#link-git-credential-helpers-to-selected-store-files) resolves supported declarations against the supplied file selection and shows where coverage ends.

### Recognize Apache password verifier files

Rule version 37 recognizes `htpasswd` from complete account and verifier records in a sample up to 8 KiB. It accepts bcrypt, APR1, SHA-crypt with SHA-256 or SHA-512, and the wrapped SHA-1 form. Each supported record uses an ASCII account name and a verifier with the expected syntax. Blank lines and comments are skipped. Duplicate account names, mixed supported and unsupported records, and partial samples leave the specialized format unconfirmed. A valid 65th account reports `document-limit`.

```sh
dumbest-security synthetic-format-file fixtures/htpasswd-verifiers-v1 \
  --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence htpasswd
```

The report records a potential credential field and uses `unclassified` for the verifier value. Account names, salts and verifiers stay inside the sealed worker. The recorded label describes file syntax. Account validity and password verification require separate evidence.

Rule version 38 also recognizes `apache-auth-config` in a bounded UTF-8 sample with an `AuthUserFile` directive and balanced sections. It records a reference-shaped field. [Link declared files in a synthetic capture](catalog.md#link-apache-authuserfile-declarations-to-selected-verifier-files).

### Container registry authentication JSON

Rule version 18 recognizes `registry-auth-json` in a complete JSON object containing supported registry entries under `auths`, or a nonempty helper label in `credsStore` or `credHelpers`. The detector uses the same JSON duplicate-key, nesting, collection and byte limits as the general scanner. A filename or `.docker` directory hint is optional.

A supported `auth` value with a Base64-encoded user and password shape contributes literal or empty credential evidence according to the password position. Unrecognized string contents contribute unclassified evidence. The detector also observes the shapes of `password`, `identitytoken` and `registrytoken` strings. A nonempty helper label contributes reference-shaped evidence. An empty registry entry can identify the format with no credential observation. An incompatible specialization falls back to the ordinary JSON findings. Invalid or over-budget JSON follows the existing malformed and document-limit behavior.

```sh
dumbest-security synthetic-format-file fixtures/registry-auth-json-v1.json
```

Only fixed labels and sample positions leave the sealed worker. Registry selectors, helper names and encoded or decoded values stay inside it. The detector makes syntax observations and performs zero helper invocations, registry requests or credential verification. [Saved format lineage](catalog.md#trace-declared-workloads-from-a-format-observation) can use either the format label or a credential value label to find the declared workloads for the same captured samples.

Rule version 83 adds redacted selector details to the detector and whole-file, single-sample snapshots. Each row keeps the shapes of encoded auth, password, identity token and registry token fields separately. It also indicates whether a helper was declared for that selector. A default helper appears separately. The report counts all observed selectors and includes up to twelve rows, ordered by the original selector within that file. Positions are local to the observation. They establish neither authentication precedence nor runtime use.

Recorded occurrence reviews, history and workload impact retain the same details. Both SQLCipher and the isolated PostgreSQL broker replay the archived selector summary. The desktop displays it beside the archived observation and its declared consumers. [PostgreSQL occurrence review](postgres.md#review-archived-occurrence-formats-across-a-capture)

#### Legacy Docker registry authentication files

Rule version 74 recognizes an unwrapped `.dockercfg` map as `dockercfg-json`, including in extensionless files. Every root key must have a registry-like authority such as a dotted host, a host with a port or `localhost`. Each entry must use recognized registry fields, and at least one must declare a string `auth` field. The reader applies the same bounded JSON and value-shape checks as the modern configuration. An unclassified auth value leaves literal and empty assessments unresolved.

Use the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) with `dockercfg-json credential-value-literal` after recording the selected file and attaching its workload declarations. The resulting evidence carries the recorded occurrence and closed labels. Registry selectors, account names and credential values stay inside the sealed worker.

### Detect Google Application Default Credentials JSON

Rule version 42 recognizes `google-credentials-json` from two document shapes, including in extensionless files. The sealed worker uses the common 8 KiB sample limit, JSON document limits and duplicate-key checks.

- An `authorized_user` object requires a client ID and string values for `client_secret` and `refresh_token`. Optional `token` and `rapt_token` strings contribute the same observations.
- A `service_account` object requires nonblank `client_email` and `token_uri` strings and a string in `private_key`. The string establishes field shape. Key validity and endpoint use require separate evidence.

An empty credential string contributes `credential-value-empty`. Other strings, including written substitutions such as `${FIXTURE_TOKEN}`, contribute `credential-value-literal`. Incomplete or incompatible shapes receive the general JSON classification. The projection carries the format label and these fixed observations. It keeps identifiers, endpoint strings, keys and tokens inside the worker.

Use the [recorded capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) with `google-credentials-json credential-value-literal` to select declared workloads linked to occurrences with both labels.

### Follow a Google external account's declared token file

Rule version 43 recognizes `google-external-account-json` when an `external_account` object declares an audience, a subject token type and a file-backed `credential_source`. The source format defaults to text. A declared JSON source supplies a nonblank subject token field name. Ambiguous source objects and unsupported provider variants receive the general JSON classification. A recognized declaration contributes reference-shaped evidence.

The recorded lineage command evaluates the declared path against the exact, caller-selected occurrences from one saved scan. Each supplied file must fit the 8 KiB whole-sample limit. Supply `--base ABS_CWD` when resolving a relative path against a known working directory. Paths involving parent traversal, unresolved expressions or a missing relative base are reported as deferred. A supported path outside the selection is reported separately. The report carries the source format, match state and numeric positions. Provider selectors, field names, original paths and contents stay in the sealed worker.

```sh
dumbest-security observe-occurrence-google-external-account-lineage \
  DB KEYS domain.synthetic SCAN RFC3339 --base ABS_CWD \
  -- CONFIG_OCC CONFIG TOKEN_OCC TOKEN_FILE |
  dumbest-security from-format-lineage google-external-account-coverage
```

Use the [encrypted format lineage archive](catalog.md#trace-declared-workloads-from-a-format-observation) to save the snapshot, or [bind it to the matching archived scan](postgres.md#bind-recorded-format-lineage-to-a-scan) in PostgreSQL. Read the bound report with `from-format-lineage-source google-external-account-coverage` or evaluate declared impact with `from-format-lineage-source impact sample.01` for the supplied token file in the example. The report records a static file reference. Authentication and use at runtime require their own evidence.

Use the [consumer review](catalog.md#review-declared-consumers-of-a-google-external-account) to trace from the selected token file through the configuration to workloads declared in the same capture. It also shows declarations made directly for the token-file occurrence.

### Detect Compose credential declarations

Rule version 21 recognizes `compose-manifest` from a YAML or JSON document with a top-level service map and a named service that declares an `image` or `build`. Recognition uses the document structure and applies to extensionless inputs. Documents without that service shape receive the ordinary YAML or JSON analysis.

The detector reads credential-shaped entries in service `environment` and `build.args` maps or lists. Bare variable names, null map entries and single-variable substitutions contribute reference-shaped observations. Explicit empty strings contribute empty observations. Escaped dollar signs stay literal, and substitutions with defaults or other composite expressions contribute unclassified observations. Literal secret names in service or build `secrets` lists and their long-form `source` fields contribute reference observations.

```sh
printf '%s\n' '{"services":{"worker":{"image":"example.invalid/fixture","environment":["APP_TOKEN","EMPTY_SECRET="]}}}' |
  dumbest-security synthetic-format
```

The detector uses the existing 8 KiB sample limit, document limits and duplicate-key checks. YAML anchors, aliases, tags and merge keys retain the same refusal behavior. Service names, variable names, image selectors and values stay in the sealed worker. The recorded observations describe declarations in one supplied document. A separate sealed workflow resolves literal secret sources to explicitly selected files and records the remaining coverage. [Compose secret references](catalog.md#link-compose-secret-declarations-to-selected-files)

### Detect npm registry credentials

Rule version 26 recognizes `npm-registry-auth` from flat configuration assignments with an npm authentication setting scoped to a registry, even on a file without an extension. A scope starts with `//` and contains a host, an optional port and an optional path. The whole sample must fit 8 KiB and 128 assignments. Repeated scoped keys and sections fall back to general format detection.

- A supported literal value in `_authToken`, `_auth` or `_password` contributes literal evidence. An empty value contributes empty evidence. Whole-variable substitutions such as `${NPM_TOKEN}` and `${NPM_TOKEN?}` contribute reference evidence. Composite substitutions and unsupported escaping contribute unclassified evidence.
- A nonempty literal `keyfile` setting contributes reference evidence. Usernames, email addresses, CA files and certificate files identify scoped settings and contribute no credential value evidence on their own.

```sh
printf '%s\n' '//packages.synthetic.invalid/team/:_authToken=${NPM_TOKEN?}' |
  dumbest-security synthetic-format
```

The worker treats registry addresses, credential strings and file paths as inert data. Only the format and the fixed evidence labels leave it. Use the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) to trace workloads declared for those occurrences or the [recorded credential comparison](credential-reuse.md#compare-credential-literals-from-recorded-occurrences) to compare a single literal registry token. [npm configuration syntax](https://docs.npmjs.com/cli/v11/configuring-npm/npmrc/)

The [npm client file projection](catalog.md#link-npm-client-certificate-and-key-declarations) links scoped certificate and key paths to explicitly selected files and retains missing or deferred declarations in the report.

### Detect Maven settings credentials

Rule version 27 recognizes `maven-settings` from a complete Maven settings XML document, including a file with no extension. It recognizes an unprefixed `settings` root in Maven settings namespace 1.0.0, 1.1.0 or 1.2.0. An unnamespaced document needs at least one named entry under `servers/server` or `proxies/proxy`.

- Direct server `password` and `passphrase` fields and direct proxy `password` fields contribute credential observations. Usernames and nested plugin settings supply no structured credential observations on their own.
- Whole property expressions such as `${env.MAVEN_PASSWORD}` and nonblank server `privateKey` paths contribute reference observations. Blank fields contribute empty observations. Mixed substitutions and brace-delimited values contribute unclassified observations. Plain password or passphrase text contributes literal evidence.

~~~sh
printf '%s\n' '<settings><servers><server><id>synthetic</id><password>${env.MAVEN_PASSWORD}</password></server></servers></settings>' |
  dumbest-security synthetic-format
~~~

The sealed reader accepts UTF-8 and BOM-marked UTF-16. It uses the 8 KiB sample limit with additional depth, event, attribute, entry and scalar bounds. It refuses doctypes, processing instructions, custom entities, namespace changes, repeated credential fields and extra roots. The supported attribute subset accepts literal attribute values. A malformed or limited sample carries no structured field observations. Schema locations, servers, values and key paths stay inert inside the worker. Use the same verified occurrence and capture impact workflow to find workloads declared for a matching file. [Capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture)

The [Maven file lineage workflow](catalog.md#link-maven-servers-to-recorded-key-files) matches declared private key paths to an explicitly selected set inside the same sealed worker. Its projection retains server and sample positions and fixed binding states.

### Detect Gradle properties

Rule version 35 recognizes `gradle-properties` in complete UTF-8 samples, including extensionless files. A recognized sample contains an `org.gradle.*` or `systemProp.*` property or a supported Gradle signing property. The detector accepts space, tab, `=` and `:` separators, along with comments, escaped names and continued lines. It limits the sample to 8 KiB, 128 properties and 128 bytes per decoded key. Duplicate decoded keys, invalid Unicode escapes and incomplete continuations leave the specialized label unconfirmed.

Password, token, API key and signing fields contribute empty, literal, reference or unclassified observations. A declared signing keyring or JSSE store path contributes a reference shape. The worker also examines supported `-D` properties inside `org.gradle.jvmargs`. The sealed parser treats properties and JVM arguments as text and returns fixed evidence labels. Property names, values, arguments and paths stay inside the worker.

```sh
dumbest-security synthetic-format-file fixtures/gradle-properties-v1 \
  --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence gradle-properties
```

Attach an observation to a recorded occurrence and use the label with the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) to find declared consumers of the selected file.

Use the [Gradle file lineage workflow](catalog.md#link-gradle-declarations-to-selected-files) to match static key store, trust store and signing keyring declarations against an explicit file selection.

### Detect Cargo registry credential files

Rule version 36 recognizes the token tables used by Cargo credential files from complete UTF-8 samples. It accepts a string `token` in `registry` or `registries.<name>` tables, including dotted keys and inline tables. A credential document may contain both kinds of tables. The name of the file plays no part in the content check.

The worker reports an empty string as empty evidence and any other token string as literal evidence, including a string shaped like an environment expression. Registry names and token values stay in the worker. Other fields, unexpected table shapes and non-string tokens leave the specialized label unconfirmed. The bounded TOML parser still supplies generic observations where the document is valid.

```sh
dumbest-security synthetic-format-file fixtures/cargo-registry-credentials-v1 \
  --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence cargo-registry-credentials credential-value-literal
```

The second label narrows the format search to samples with that credential evidence. The [desktop catalog](local-queries.md#combine-format-and-credential-evidence) exposes the same filter.

Attach the format observation to a recorded occurrence and use the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) to inspect declared workloads. The evidence describes the supplied file. Cargo configuration merging, environment variables, credential providers and successful authentication require separate evidence.

The [Cargo registry lineage workflow](catalog.md#link-cargo-manifest-registries-to-selected-credential-files) matches explicit registry names in a selected synthetic manifest to named token entries in selected credential files. It exposes counts and sample positions.

### Detect libpq connection service files

Rule version 40 recognizes an extensionless `pg_service.conf` fragment as `postgres-service-config` when its named sections contain a libpq selector or TLS file setting. The detector describes explicit inline passwords and file declarations with closed labels. It accepts a bounded UTF-8 sample with up to 32 services and 128 assignments. Repeated section or option names cause refusal of the specialized parse.

The [service lineage workflow](catalog.md#trace-libpq-service-password-and-tls-files) matches declarations to an explicitly selected set of files and can report the first matching password row without returning its value or selectors.

### Detect Apache TLS configuration fragments

Rule version 44 recognizes a bounded UTF-8 Apache fragment containing `SSLCertificateFile`, `SSLCertificateKeyFile`, `SSLCertificateChainFile`, `SSLCACertificateFile` or `SSLCARevocationFile`. It checks line syntax and balanced sections and emits the fixed `apache-tls-config` and credential-reference labels independently of the filename. A fragment also recognized for `AuthUserFile` retains the Apache authentication label in general format detection. The [explicit TLS lineage command](catalog.md#link-apache-tls-directives-to-selected-files) records the TLS declarations in either case and accepts a configuration up to 64 KiB and 2,048 lines.

Rule version 69 also recognizes Apache TLS fragments containing only `SSLProxyMachineCertificateFile`, `SSLProxyMachineCertificateChainFile`, `SSLProxyCACertificateFile` or `SSLProxyCARevocationFile`. The lineage report keeps their file roles distinct from the server-side TLS roles.

### Detect NGINX TLS configuration fragments

Rule version 46 recognizes `nginx-tls-config` in bounded UTF-8 fragments with balanced blocks and semicolon-terminated statements. It recognizes `ssl_certificate`, `ssl_certificate_key`, `ssl_client_certificate`, `ssl_trusted_certificate`, `ssl_crl` and `ssl_password_file` independently of the filename. The detector considers top-level fragments and declarations inside supported `http`, `stream`, `server` and `location` blocks. It skips declarations inside other block types such as `map`. The [NGINX TLS lineage command](catalog.md#link-nginx-tls-directives-to-selected-files) handles explicitly selected configurations up to 64 KiB and resolves static arguments against a sealed file selection.

Rule version 75 also recognizes `ssl_session_ticket_key` in top-level fragments and `http`, `stream` and `server` blocks. The attachment keeps repeated declarations in fragment order and records their declaring block and selected file position. The evidence comes from the declaration. An opaque selected file keeps its independently detected format.

### Detect WireGuard configurations and key fields

Rule version 76 recognizes `wireguard-config` in supported UTF-8 WireGuard and wg-quick configurations, including extensionless files. The sample can include one `[Interface]` section followed by multiple `[Peer]` sections. The detector recognizes `PrivateKey` in the interface and `PresharedKey` in peers with a `PublicKey` declaration. It reports empty, literal and reference-shaped value evidence using the usual credential labels. Public-key declarations can identify a configuration without contributing confidential key evidence.

The `credential-pattern-wireguard-private-key` and `credential-pattern-wireguard-preshared-key` labels identify the corresponding fields when the written value matches the 44-character padded Base64 shape. The worker checks text and section placement. Hook commands and template expansions stay inert. Evidence describes syntax in the sampled file. Key validity and active VPN configuration require separate evidence.

Use the [recorded occurrence workflow](catalog.md#observe-format-evidence-at-a-recorded-occurrence) to save the evidence, then select either key label in the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture). The result identifies explicitly declared workloads for the matching file occurrences. The snapshot contains labels and occurrence numbers.

### Detect OpenVPN configurations

Rule version 77 recognizes `openvpn-config` in an 8 KiB UTF-8 sample, including extensionless files. It looks for a VPN-specific directive or connection block and at least one supported material declaration. File settings contribute reference evidence. An embedded private key, credential or key bundle contributes literal or empty evidence according to its block. An interactive credential prompt contributes unclassified evidence.

The [OpenVPN lineage worker](catalog.md#link-openvpn-declarations-to-selected-files) accepts larger configurations and resolves only against explicitly selected, pinned files. The report carries file roles, connection positions and resolution states.

### Detect NetworkManager connection profiles

Rule version 78 recognizes `networkmanager-keyfile` from UTF-8 content, including extensionless files. The profile must declare a connection ID, a canonical UUID and a recognized connection type. The parser accepts up to 256 lines within the 8 KiB sample. Duplicate groups or settings make the profile ambiguous.

The [NetworkManager lineage worker](catalog.md#link-networkmanager-declarations-to-selected-files) reports recognized certificate and key declarations in 802.1X and the NetworkManager OpenVPN plugin. It also reports the presence of recognized inline or empty credential fields in 802.1X, Wi-Fi security, VPN secrets and WireGuard.

### Detect PostgreSQL TLS configuration fragments

Rule version 39 recognizes a UTF-8 sample containing an explicit `ssl_cert_file`, `ssl_key_file`, `ssl_ca_file` or `ssl_crl_file` setting as `postgres-tls-config`. The detector uses supported single-line PostgreSQL assignment syntax and emits reference evidence. It accepts extensionless files and keeps file paths, include arguments and other setting values inside the sealed worker.

The general format detector uses its 8 KiB sample limit. The [dedicated TLS lineage worker](catalog.md#link-postgresql-tls-settings-to-selected-files) handles larger configurations and resolves only against explicitly selected files.

### Detect Python package registry settings

Rule version 28 recognizes `pypirc` and `pip-index-config` in bounded UTF-8 samples, including files with no extension. The detector only interprets static configuration syntax.

- A publishing configuration can list custom repositories under `[distutils]` with `index-servers`. The detector inspects the named sections and also recognizes the standard `[pypi]` and `[testpypi]` sections on their own. Repository passwords contribute empty, literal, reference-shaped or unclassified observations. A username alone supplies no credential evidence.
- An installation configuration can use `index-url` and `extra-index-url` in the supported pip sections, including `[global]`, `[install]` and `[download]`. The detector checks HTTP(S) authorities and supports lists continued on indented lines. A URL without user information supplies no credential evidence. A lone value before `@` contributes unclassified evidence, since the text can represent an account or a token. A supplied password contributes its lexical shape. The same authority checks apply to publishing repository URLs.

The worker limits the sample to 8 KiB, 32 sections, 128 assignments and 256 nonblank, noncomment lines. Duplicate settings or sections, ambiguous normalized pip option names, inherited defaults and malformed authorities leave the specialized format unconfirmed. Reference-shaped expressions such as `${NAME}` and `%(name)s` remain inert. The worker emits fixed labels while retaining registry names, usernames, URLs and password text inside the sealed process.

```sh
dumbest-security synthetic-format-file fixtures/python-publishing-v1
dumbest-security synthetic-format-file fixtures/python-package-indexes-v1
```

Attach a verified observation to an existing scan occurrence and use `pypirc` or `pip-index-config` in the [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture). The result identifies declared consumers of the recorded file. The same evidence labels can be reopened in the desktop and both catalogs.

For a recognized pip configuration, the TLS file worker matches `cert` and `client-cert` against explicitly selected files and can bind those matches to recorded occurrences. [Pip TLS file workflow](catalog.md#link-pip-tls-settings-to-selected-files)

### Detect AWS shared profiles

Rule version 33 recognizes `aws-shared-profile` in bounded UTF-8 INI samples, including extensionless files. AWS access key IDs identify the format. Secret access keys and session tokens contribute empty, literal, reference-shaped or unclassified observations. The access key ID itself supplies no secret value observation.

In `[default]` and `[profile NAME]`, the detector also checks declared sources such as `source_profile`, `credential_source`, `role_arn`, `sso_session`, `web_identity_token_file` and `credential_process`. A supported declaration contributes a reference shape. The worker keeps profile names, arguments, file paths and credential text inside the worker. It treats the declared process and provider as inert input.

```sh
dumbest-security synthetic-format-file fixtures/aws-shared-profile-v1 \
  --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence aws-shared-profile
```

The parser limits the whole sample to 8 KiB, 32 sections, 128 assignments and 256 nonblank, noncomment lines. Duplicate settings or effective profile names, malformed syntax and multiline credential settings leave the specialized label unconfirmed. Saved observations can be queried through the [verified occurrence and capture impact workflow](catalog.md#evaluate-all-declared-consumers-in-a-capture). The label records static configuration evidence for the selected file. Resolving identities and confirming workload use takes separate evidence.

Use the [AWS source profile workflow](catalog.md#trace-declared-aws-source-profiles) to follow declared profile relationships across a selection of synthetic files.

### Recognize GnuPG option files

Rule version 34 recognizes a bounded UTF-8 subset of `gpg.conf` and `gpg-agent.conf` as `gnupg-config` and `gnupg-agent-config`. Each recognized file contains an option specific to one program, and the complete sample must use supported directives and argument shapes. A shared-only fragment, mixed GnuPG and agent options, an unknown directive or an incomplete argument leaves the specialized label unconfirmed. Option names use the spelling shown in option files, without the leading dashes.

Key selectors, keyring and trust database declarations, passphrase inputs by file or descriptor, and agent helper programs contribute reference observations. An inline passphrase value contributes a literal or empty observation. Cache lifetimes and other recognized policy options can identify the configuration without contributing a credential observation. The worker keeps all values opaque and leaves paths, programs and descriptors untouched.

```sh
dumbest-security synthetic-format-files 2026-03-01T00:00:00Z -- \
  fixtures/gnupg-options-v1 fixtures/gnupg-agent-options-v1 |
  dumbest-security from-format-snapshot find-evidence gnupg-agent-config
```

The worker examines up to 8 KiB, 128 directives and 4 KiB per directive line. It accepts spaces and tabs as separators, full-line comments and LF or CRLF line endings. File and key selector arguments use a single token or an enclosed quoted value. The format labels and credential evidence can also be attached to a verified occurrence and used in [capture impact queries](catalog.md#evaluate-all-declared-consumers-in-a-capture). Evaluating effective GnuPG settings and resolving referenced keys require separate evidence.

The [GnuPG file lineage worker](catalog.md#link-gnupg-keyring-and-trust-database-declarations-to-selected-files) matches explicit public keyring and trust database declarations against a pinned selection.

### Detect kubeconfig credential declarations

Rule version 25 recognizes the fixed label **kubeconfig** from a complete YAML or JSON document, including files with no extension. It requires the exact root declarations **apiVersion: v1** and **kind: Config** plus at least one named entry with the corresponding **cluster**, **context** or **user** mapping. Empty or null collections are allowed alongside a valid entry. A malformed entry or collection falls back to general YAML or JSON detection when the underlying document is valid. The existing byte, depth, collection and duplicate-key limits still apply. YAML aliases, tags and extra documents are refused.

- Within **users[].user**, nonblank strings in **token**, **password** and **client-key-data** contribute literal observations. Strings are kept opaque.
- Nonblank **tokenFile** and **client-key** strings contribute reference observations. An **exec** mapping with a nonblank **command**, or an **auth-provider** mapping with a nonblank **name**, also contributes a reference.
- Null credential fields and blank strings in credential value or path fields contribute empty observations. Other scalar types and unsupported credential shapes contribute unclassified observations. Public CA and client certificate fields supply no credential field observations on their own.

The sealed worker emits fixed labels. It never follows paths, invokes providers, connects to a server, tests authentication or decodes key data. The [capture impact query](catalog.md#evaluate-all-declared-consumers-in-a-capture) can match the format and the observed value kinds against workloads explicitly declared for the selected file occurrences.

The [kubeconfig file projection](catalog.md#link-kubeconfig-contexts-to-selected-files) resolves each context's cluster and user names to their entries inside the sealed worker. It links only explicitly selected CA, certificate, key and token files and reports the result by position.

### Detect Kubernetes manifests with Secret evidence

Rule version 58 recognizes `kubernetes-manifest` in whole UTF-8 JSON and YAML reads. The same bounded parser used by the Kubernetes connector checks the manifest, YAML stream or `v1/List` for supported Secrets, Pod specs or Ingress objects. The evidence records whether the bundle contains empty or populated Secret values and explicit Secret references. The format is independent of the filename, including files retained as `unprofiled-file`. SOPS metadata remains on the encrypted-document path.

Rule version 73 also recognizes `v1/ServiceAccount` objects. Declared `imagePullSecrets` contribute reference-shaped evidence, including in extensionless manifests. [Recorded ServiceAccount lineage](reference-governance.md#trace-image-pull-secrets-through-serviceaccounts) binds the account's file occurrence to its workload consumers.

The general classifier applies its 8,192-byte whole-file limit. Large files identified by metadata can be selected explicitly for the [recorded Kubernetes reader](reference-governance.md#trace-secrets-from-recorded-manifest-files), which supports up to 64 KiB across the selected files.

### Find sensitivity evidence in Terraform state

Rule version 64 recognizes Terraform state version 4 and state exports with JSON format version 1.x as `terraform-state-json`. Recognition uses the document structure and works without a filename hint. Automatic format discovery uses the existing JSON duplicate-key, nesting, collection and 8 KiB whole-file limits. Rule version 65 also supports an [explicit recorded read](catalog.md#observe-larger-terraform-state-files) of UTF-8 state files up to 1 MiB.

A sensitive output with a nonempty string contributes literal evidence. An explicitly empty string or null contributes empty evidence. Missing values and other value shapes contribute unclassified evidence.

Rule version 66 also applies those shape checks to marked resource values. In raw state, it follows attribute names, string keys and numeric indices inside the marked resource instance. In JSON state exports, it matches true sensitivity flags to keys and array positions in the corresponding resource values, including in child modules. An unresolved mark or a marked collection contributes unclassified evidence. Earlier observations retain their original labels.

Rule version 67 includes [resource positions in recorded state reviews](catalog.md#review-terraform-resource-evidence) produced by the explicit reader.

The worker keeps output names, resource addresses, paths and values inside the sealed process. The labels describe the captured declarations and value shapes. Credential validity and runtime use require separate evidence.

```sh
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --evidence terraform-state-json --evidence credential-value-literal --count-matches |
  dumbest-security from-occurrence-format-review evidence-matches
```

Use the same labels to [trace declared consumers](catalog.md#trace-consumers-from-verified-occurrence-evidence) of recorded state files.

### Detect Dockerfile credential declarations

Rule version 22 recognizes `dockerfile` from build instructions beginning with `FROM` or with `ARG` before the first stage. It requires a recognized `FROM` declaration and works with extensionless files. The detector follows line continuations and skips the bodies of supported BuildKit heredocs. It reads up to 128 instructions, 32 stages, 128 arguments per declaration and eight heredoc markers per instruction within the 8 KiB sample limit.

Credential-shaped names in `ARG` and `ENV` contribute empty, literal, reference or unclassified observations. An `ARG` with no default and a whole variable expansion count as references. Composite expansions stay unclassified. Leading `RUN --mount` flags with a literal `type=secret` or `type=ssh` contribute reference evidence. The detector examines declarations in the supplied text without evaluating stage inheritance, deferred triggers, shell commands or the build context.

```sh
printf '%s\n' 'ARG APP_TOKEN' 'FROM scratch' 'RUN --mount=type=secret,id=fixture true' |
  dumbest-security synthetic-format
```

Only fixed format and value-kind labels leave the sealed worker. Variable names, selectors, mount arguments and source values stay in that worker. [Saved format lineage](catalog.md#trace-declared-workloads-from-a-format-observation) can query the observed format and the workloads explicitly linked to its samples.

### Detect systemd service credential declarations

Rule version 19 recognizes `systemd-service` from a `[Service]` section with a recognized directive. The scanner accepts extensionless unit fragments and drop-ins. It examines the supplied text within the 8 KiB sample limit, with up to 32 sections, 128 directives and 128 assignments per `Environment=` directive.

- `LoadCredential=`, `LoadCredentialEncrypted=` and `ImportCredential=` produce reference-shaped evidence for supported credential IDs, paths and import selectors. An omitted load source describes a lookup by ID.
- `Environment=` examines credential-shaped variable names and `%d/` credential directory paths. It recognizes whole-item quoting, C-style escapes and continued lines with intervening comments. `$` remains literal in a systemd environment value. Other specifier expressions are unclassified.
- `SetCredential=` produces literal-shaped evidence for an inline payload. `SetCredentialEncrypted=` reports a nonempty inline payload as unclassified. `EnvironmentFile=` helps identify the service format, since the path alone supplies no credential field evidence.

The rules describe declarations present in the fragment. Resolving their effective configuration would require the other fragments, ordering and service-manager context. The scanner emits only fixed labels and leaves declared files, sockets and credential stores untouched. A malformed recognized fragment reports `malformed`. A fragment that exceeds the document parser budget reports `document-limit`. See the systemd manuals `systemd.syntax(7)` and `systemd.exec(5)` for the source syntax.

### Classify selected systemd environment files

The explicit systemd lineage projection selects the `systemd-environment-file` grammar for a pinned sample reached by an `EnvironmentFile=` declaration. Detector rule 20 accepts UTF-8 assignments, comments, quoted values spanning lines and backslash continuations. It rejects invalid names, unterminated quoted values, invalid UTF-8, NUL, BOM and Unicode noncharacters. It reads up to 128 assignments in an 8 KiB sample. Dollar signs, backticks and percent specifiers in values are treated as literal characters.

The last assignment to an exact variable name in one file determines its shape. The report carries fixed format labels and empty or literal evidence for recognized credential-shaped names. Unlinked candidates retain ordinary content detection. Evaluation across files and the running service's effective environment require separate evidence. [Systemd lineage projection](catalog.md#include-selected-systemd-environment-files)

### OpenSSH public-key text

Rule version 9 recognizes complete samples containing OpenSSH public-key records. It uses the same canonical public blob decoder as the [sealed SSH inventory](ssh.md). The printed key type must match the type encoded in the blob. Every nonblank, noncomment line must contain a supported record. The existing 8 KiB sample and 64-record limits apply.

A sample with only key-first records yields `ssh-public-keys`. A sample with at least one recognized comma-separated option field yields `ssh-authorized-keys`. The detector checks option names and the shape of quoted values. It leaves values uninterpreted. Saved reports keep their original observations.

Rule version 17 adds `ssh-known-hosts` for samples composed entirely of [supported host records](ssh.md#inventory-synthetic-known-hosts), with at least one marker, hashed host, or distinctive address or pattern. Use the explicit `known-hosts` input kind to inventory files containing only bare aliases. Public blobs, host patterns, hashes, comments, options and key algorithms stay inside the format worker. The report carries the format label and sample position with partial coverage. Authentication, access and trust require separate evidence.

```sh
dumbest-security synthetic-format-file fixtures/ssh-public-v1.txt
dumbest-security synthetic-format-file fixtures/ssh-known-hosts-v1.txt
```

### Recognize OpenSSH private-key files

Rule version 57 distinguishes `openssh-private-key` from `openssh-encrypted-private-key` in a complete OpenSSH private-key envelope of up to 8,192 bytes. The worker checks the armor, up to 12 supported public-key records, the cipher and KDF declarations, and the lengths of the opaque payload and any authentication tag. This also applies to files without an extension.

```sh
dumbest-security synthetic-format-file /ABS/SYNTHETIC-KEY \
  --snapshot 2026-12-20T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence openssh-encrypted-private-key
```

An opening marker alone gives the existing `private-key-armor` observation. Oversized files read by header keep the `prefix-sample` marker. The complete encrypted form leaves credential field and pattern rules unassessed with `encrypted_content`. The output contains fixed labels and sample positions. Key bytes, comments and encryption parameters stay inside the sealed worker. A [verified occurrence](catalog.md#observe-format-evidence-at-a-recorded-occurrence) binds the label to the captured file version so [capture impact](catalog.md#evaluate-all-declared-consumers-in-a-capture) can follow recorded workload declarations.

### Recognize OpenSSH certificates by contents

Rule version 32 recognizes `ssh-certificates` in complete samples of OpenSSH V01 certificate records. The text type and the encoded type must match. The worker checks canonical Base64 and parses the full wire record with the existing SSH decoder. The sample and record bounds also apply to files without an extension. A sample can contain both user and host certificates.

```sh
dumbest-security synthetic-format-file fixtures/ssh-certificates-v1.txt
```

The report carries the format label and sample position. Certificate blobs, principals, key IDs, serials and comments stay inside the worker. Signature validity, trust and use require separate evidence. Use the [recorded OpenSSH configuration projection](ssh.md#bind-openssh-file-references-to-a-saved-capture) to trace a `CertificateFile` declaration to the selected occurrence.

### Recognize OpenSSH client configuration

Rule version 31 recognizes `ssh-client-config` in complete UTF-8 fragments with supported client-specific directives. The worker accepts case-insensitive keywords, whitespace or one equals separator, simple double quotes and comments. The bounds are 8 KiB, 128 directives and 32 arguments per directive. Unknown options, escapes and malformed lines fall back to ordinary detection.

An `IdentityFile` or `CertificateFile` path contributes `credential-value-reference` evidence. The `none` setting contributes no reference. `UserKnownHostsFile` and `GlobalKnownHostsFile` help identify the configuration, with their values treated as host trust settings. `Include`, `Match exec` and `ProxyCommand` remain text in the sample. The report carries fixed evidence labels and sample positions. Paths, aliases, usernames and command text stay inside the sealed worker.

```sh
printf '%s\n' 'Host fixture' '  IdentityFile "synthetic path"' |
  dumbest-security synthetic-format
```

The [verified occurrence workflow](catalog.md#observe-format-evidence-at-a-recorded-occurrence) binds the observation to the captured file version. With workload declarations attached to that scan, [capture impact](catalog.md#evaluate-all-declared-consumers-in-a-capture) can select `ssh-client-config` or `credential-value-reference`. The resulting paths follow catalog declarations to the observed configuration. The [OpenSSH file projection](ssh.md#link-client-configuration-to-selected-files) matches declarations to an explicit selection. Effective settings and identity-file use require separate evidence.

### Recognize OpenSSH server configuration

Rule version 81 recognizes `ssh-server-config` in supported UTF-8 fragments with a server-specific setting such as `AuthorizedKeysFile`, `HostKey` or `PermitRootLogin`. It applies the same 8 KiB, directive and argument limits. An active `AuthorizedKeysFile` setting contributes `credential-value-reference` evidence. The detector accepts `none` as a standalone setting. Unsupported directives, including command-based key sources, leave the input to ordinary format detection. [Trace authorized-key declarations](ssh.md#trace-authorized-key-files-to-server-configuration)

Rule version 82 recognizes `TrustedUserCAKeys` and `RevokedKeys` declarations. It also labels the version 1 OpenSSH Key Revocation List header, including in an oversized file's bounded prefix. The KRL observation describes the header. [Server certificate-authority and revocation review](ssh.md#trace-server-certificate-authorities-and-revoked-keys)

### Recognize credential keys and Secret manifests

Rule version 11 recognizes common credential keys across the bounded JSON, YAML, TOML, INI and assignment parsers. It matches complete ASCII segments separated by underscores, hyphens or dots, without regard to case. Examples include `DATABASE_PASSWORD`, `AWS_SECRET_ACCESS_KEY`, `APP_REFRESH_TOKEN` and `service.private-key`. It also accepts conventional spellings such as `clientSecret` and `privateKey`. A keyword inside another word or followed by a setting suffix such as `_FILE`, `_ID` or `_EXPIRY` does not match these rules.

For JSON and YAML, a single root object declaring `apiVersion: v1` and `kind: Secret` contributes observations from direct string entries in its root `data` and `stringData` maps. The keys can be arbitrary names made up of ASCII letters, digits, dots, underscores or hyphens. The check is independent of field order and the filename. Nested manifests, other kinds, other API versions and non-string values do not qualify for this contextual rule. Existing document limits, duplicate-key checks and YAML restrictions still apply.

```sh
printf '%s\n' '{"apiVersion":"v1","kind":"Secret","stringData":{"example":"synthetic"}}' |
  dumbest-security synthetic-format
```

The report uses the same fixed format and value-kind labels. It contains no manifest names, keys or values. Value kinds describe the supplied text. The worker does not decode encoded fields, resolve variables, contact a cluster or validate credentials. Stored reports retain the version and evidence originally recorded.

### Recognize DER certificates and keys by contents

Rule version 12 recognizes one complete DER envelope in a whole-file sample. The labels are `certificate-der`, `certificate-request-der`, `spki-public-key-der` and `pkcs8-private-key-der`. Recognition uses the bounded X.509 parser and the borrowing PKCS#8 and SPKI decoders, independent of the filename. A prefix sample cannot establish that the object is complete.

Rule version 14 adds `encrypted-pkcs8-der` for the [PKCS#8 encrypted envelope](https://www.rfc-editor.org/rfc/rfc5208.html#section-6) with PBES2 parameters. The worker checks for the PBES2 algorithm identifier, a parameter sequence containing the key derivation and encryption scheme identifiers, and a nonempty encrypted data field. It borrows the DER fields and reports only the format label.

Rule version 15 adds `pkcs12-der` for complete [PKCS#12 PFX v3 containers](https://www.rfc-editor.org/rfc/rfc7292.html#section-4) whose authenticated safe is wrapped in a PKCS#7 data record. The worker checks the nested data or encrypted-data framing and the optional MAC record. All fields are borrowed from the input. The output contains one format label. Integrity, certificate trust and the kind of each encrypted bag require separate evidence. Signed safes and BER streaming envelopes are outside this rule. The checked-in synthetic example contains an encrypted certificate bag.

Rule version 79 adds `pkcs7-certificate-bundle-der` and `pkcs7-certificate-bundle-pem` for complete certificate-only SignedData within the 8 KiB sample. It recognizes the DER container and its `PKCS7` or `CMS` PEM armor. This profile requires a nonempty set of up to twelve structurally valid X.509 certificates, empty digest and signer sets, and absent encapsulated content and CRLs. A complete PEM opening marker contributes the weaker `pkcs7-armor` observation when a complete supported container is unavailable.

```sh
dumbest-security synthetic-format-file "$synthetic_der_file"
dumbest-security synthetic-format-file fixtures/synthetic-pkcs12-der-v1.bin
set -o pipefail
dumbest-security synthetic-format-file "$synthetic_der_file" \
  --snapshot 2026-03-01T00:00:00Z | dumbest-security from-format-snapshot overview
```

These observations describe format structure. Certificate trust, request proof of possession and key validity require separate evidence. Key bytes, identities and certificate attributes stay inside the worker. Use the [public certificate inspector](pki.md) for redacted X.509 metadata and locally selected trust policy. Stored reports keep their original rule version and evidence.

### Recognize complete PEM certificates and PKCS#8 keys

Rule version 48 recognizes one to twelve X.509 certificates as `certificate-pem` when every block in the complete file has matching PEM delimiters and passes the DER structure check. A single complete PKCS#8 envelope receives `pkcs8-private-key-pem` for `PRIVATE KEY` or `encrypted-pkcs8-pem` for `ENCRYPTED PRIVATE KEY` with supported PBES2 framing. The declared PEM type must match the decoded structure. All checks use the same 8 KiB sample limit, regardless of filename.

A matching opening marker can still contribute `certificate-armor` or `private-key-armor` when only a prefix is read or the complete-structure check fails. The complete labels describe structure. Trust, key validity and password verification require separate evidence. The worker keeps decoded bytes local and returns only a format label and sample position.

Rule version 71 recognizes certificate-only bundles with full lines beginning with `#` before, between or after their PEM blocks. Each block still requires a complete X.509 certificate. Comment lines inside a block, additional PEM types in an annotated bundle and uncommented extra text prevent a complete-format observation. A prefix can report `certificate-armor` when a complete certificate opening line follows only blank lines or comments.

```sh
set -o pipefail
dumbest-security synthetic-format-file "$synthetic_pem_file" --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence encrypted-pkcs8-pem
```

The same labels can select [verified observations at recorded file versions](catalog.md#observe-format-evidence-at-a-recorded-occurrence) and trace their [declared workload consumers](catalog.md#evaluate-all-declared-consumers-in-a-capture).

#### Find certificates and a PKCS#8 key in the same PEM file

Rule version 49 recognizes a complete PEM file containing one to twelve certificates and one PKCS#8 key in either form, in any block order. The worker checks every block under the same 8 KiB limit. Additional keys, unsupported blocks and malformed blocks leave only the opening armor observation. A prefix can provide armor evidence only.

A combined file carries `certificate-with-pkcs8-key-pem` or `certificate-with-encrypted-pkcs8-key-pem` together with the existing certificate and key observations for the same occurrence. An overview counts the file under each recorded label. A search for the key type finds both standalone keys and combined files. Search for both component labels to select files containing both structures.

```sh
set -o pipefail
dumbest-security synthetic-format-file "$synthetic_combined_pem" --snapshot 2026-03-01T00:00:00Z |
  dumbest-security from-format-snapshot find-evidence certificate-pem encrypted-pkcs8-pem
```

Co-location records where the structures were observed. The [public certificate inventory](pki.md#inventory-certificates-in-a-pem-file-containing-a-key) can follow the certificate positions in a combined file. Establishing a matching key or a trusted certificate path requires independent evidence.

### Recognize PEM certificate requests

Rule version 47 labels a single complete PKCS#10 request in PEM as `certificate-request-pem`, independently of its filename. The worker accepts `CERTIFICATE REQUEST` or `NEW CERTIFICATE REQUEST` with matching opening and closing lines. It checks the decoded DER structure and rejects extra blocks or trailing nonblank content. An oversized sample whose first line is a supported opening marker can contribute `certificate-request-armor` with `prefix-sample`. The report retains the format label and sample position. Request contents and subject details stay inside the worker. The [request comparison](pki.md#compare-a-certificate-request-with-a-certificate) verifies proof of possession before relating a request to a selected certificate.

### Recognize X.509 revocation lists

Rule version 41 recognizes one complete X.509 CRL as `x509-crl-der` or `x509-crl-pem` in a whole-file sample. The PEM form requires one `X509 CRL` block with a complete DER list. A prefix sample can report `x509-crl-armor` from the first line. Only whole-file samples provide structural CRL evidence. The parser emits a closed label regardless of the filename. Issuer binding, signature verification, currency and certificate revocation are evaluated by the [recorded certificate verifier](pki.md#verify-with-crls-from-the-saved-capture).

Rule version 70 recognizes `x509-crl-bundle-pem` for two to twelve complete `X509 CRL` blocks within the usual whole-file sample limit. Every block must contain a complete DER list. The report carries the bundle label as structural evidence.

### Recognize encrypted age files

Rule version 45 recognizes `age-header` for binary age v1 files and `age-armor` for ASCII-armored files, including files without an extension. Both labels require a complete inner header and enough bytes for the minimum payload length within the sample. Whole-file armor also requires its closing line. A prefix match retains `prefix-sample` evidence in the catalog. See the [age format specification](https://age-encryption.org/v1).

The worker records the format label alone. The header fields and payload stay inside the worker. Classification uses framing only, without authenticating or decrypting the envelope.

### Recognize Ansible Vault files

Rule version 52 recognizes standalone Ansible Vault 1.1 and labelled 1.2 envelopes as `ansible-vault-envelope`, including extensionless files. The worker requires the literal header on the first line and a body written as hexadecimal text with 80-character rows. A whole sample may have a shorter final row containing pairs of digits. With `--with-headers`, an oversized file needs a complete header and at least one complete body row in the observed prefix. The catalog retains the `prefix-sample` marker for this case.

Classification checks the written framing. The vault label and payload stay in the worker and contribute no credential patterns for a recognized envelope.

Rule version 72 reports `ansible-vault-yaml` for a complete YAML document with at least one nested `!vault` literal scalar that contains supported Vault framing. The sealed worker treats that scalar as opaque. It detects credential fields and lexical patterns in the document's untagged values. A rule without a visible match remains unassessed with reason `encrypted_content`. The usual byte and YAML document limits apply. Aliases, anchors, tag directives, merge keys and other tags are refused. The catalog can replay the label and survey at their recorded observation cutoff. [Partition credential survey](catalog.md#assess-credential-rules-across-a-saved-partition-plan)

### Recognize Ansible Vault configuration

Rule version 54 recognizes a bounded INI configuration with `vault_password_file` or `vault_identity_list` in `[defaults]` as `ansible-vault-config`. Recognition uses the contents, including on an extensionless file. A populated setting contributes a credential-reference hint and an empty setting contributes an empty-value hint.

The static lineage reader accepts a single-line default path and comma-separated `id@source` entries. It resolves literal paths only against the supplied file selection. An explicitly supplied base directory establishes how to interpret relative paths. An exact label match links a selected file to its identity declaration. The reader can match version 1.2 headers in standalone envelopes and in embedded Vault values in YAML. Labels stay in the worker. Interactive prompts, dynamic expressions and unsupported syntax remain deferred. The reader keeps default password-source declarations separate from label matches. [Ansible Vault lineage](catalog.md#trace-declared-ansible-vault-password-sources)

### Recognize SOPS documents by content

Rule version 55 reports `sops-document` for a complete JSON object or single YAML mapping with a top-level `sops` mapping, a numerical release version, a syntactically wrapped MAC and at least one syntactically wrapped application value. The same document can be detected under any filename. Classification uses the existing document size and depth limits. A prefix, an encrypted-looking string alone, or a marker in a nested object cannot establish the format.

The worker can report credential fields and lexical patterns in cleartext application values. It excludes SOPS metadata and encrypted scalar values from those observations. The format label records visible syntax. The worker does not open encrypted values, verify integrity or contact a key provider. A missing credential match remains `encrypted_content` because the encrypted portion was unassessed. [Replay these observations in the catalog](catalog.md#assess-a-credential-rule-across-saved-occurrences)

Rule version 56 also records the recipient families declared under `sops` or in its `key_groups`. A direct list entry needs a nonempty recipient selector and wrapped-key field in the same mapping. Supported labels are `sops-age-recipient`, `sops-openpgp-recipient`, `sops-aws-kms-recipient`, `sops-gcp-kms-recipient`, `sops-azure-key-vault-recipient` and `sops-hashicorp-vault-recipient`. The worker retains the actual selector and wrapped key locally. A version 10 format snapshot carries one compact provider mask per sample. Repeated recipients of one family add one observation per sample. [Replay declared recipient evidence](catalog.md#trace-workloads-from-sops-recipient-declarations)

The single-file `synthetic-format-file PATH --snapshot OBSERVED_AT` command preserves the same recipient observations as the batch command.

### Recognize a Java KeyStore by contents

Rule version 29 labels a complete Java KeyStore version 1 or 2 as `jks-keystore`, including files without an extension. The sealed worker checks the bounded entry layout, modified UTF-8 fields, encrypted key envelopes, X.509 certificate records and reserved integrity footer. It skips encrypted key data and reports only the format label. The label provides structural evidence. Password verification, integrity authentication, certificate trust and JCEKS are outside this rule.

```sh
dumbest-security synthetic-format-file fixtures/synthetic-jks-trust-v1.bin
dumbest-security synthetic-format-file fixtures/synthetic-jks-trust-v1.bin \
  --snapshot 2026-12-16T00:00:00Z | dumbest-security from-format-snapshot find-evidence jks-keystore
```

The label requires a whole-file sample of at most 8,192 bytes. Larger files can contribute applicable prefix observations. Use a [recorded occurrence](catalog.md#observe-format-evidence-at-a-recorded-occurrence) to preserve the redacted label and its observation receipt against the exact captured file version.

To inventory the public certificates and compare their recorded file positions, use the [certificate inventory workflow](pki.md#inventory-certificates-at-recorded-file-occurrences). It has a separate selection budget of 64 KiB and 12 certificate positions.

### Recognize Java TLS argument files

Rule version 30 recognizes `java-tls-arguments` in complete UTF-8 samples with a `-Djavax.net.ssl.keyStore` or `-Djavax.net.ssl.trustStore` declaration in the JVM option prefix. It handles simple quotes, comment lines, operands of recognized launcher options and repeated properties. The last property in that prefix supplies the declaration. Java class, JAR and module launch boundaries end the scan of JVM options. Escaped arguments, nested argument files and unsupported launcher options fall outside the rule.

The format report carries a fixed label. The [file lineage workflow](catalog.md#link-java-tls-options-to-selected-store-files) resolves literal store paths against an explicit selection. Property values, passwords and paths stay within the sealed worker.

### Find credential fields in Java-style properties

Rule version 61 recognizes `java-properties` when a complete text sample has a dotted credential field such as `spring.datasource.password` and every property uses an explicit `=`. The same content check applies to extensionless files. Recognized structured formats, including valid TOML and YAML, and the dedicated Gradle detector retain their existing classifications.

```sh
printf '%s\n' 'spring.datasource.password=${SYNTHETIC_DB_PASSWORD}' |
  dumbest-security synthetic-format
```

The worker checks up to 128 properties in an 8 KiB sample, with a 128-byte limit for decoded keys. It accepts `#` and `!` comments, continued logical lines and Java-style escapes such as `\u002e`. It refuses the properties classification for duplicate decoded keys, malformed Unicode escapes and incomplete continuations. Property names in this subset use ASCII alphanumeric segments separated by dots, hyphens or underscores.

An empty value, a whole `${NAME}` reference and a literal have distinct evidence labels. Mixed expressions and default-value substitutions are unclassified. An unclassified property leaves any unobserved credential value classes unassessed. The output contains fixed labels and keeps property names and values inside the sealed worker. [Find consumers of a verified occurrence](catalog.md#trace-consumers-from-verified-occurrence-evidence).

#### Find store declarations in Java-style properties

Rule version 62 recognizes `java-tls-properties` when the same bounded properties grammar contains `javax.net.ssl.keyStore` or `javax.net.ssl.trustStore`. The contents identify the format, including in extensionless files, and `javax.net.ssl.keyStorePassword` and `javax.net.ssl.trustStorePassword` contribute credential hints. Use [`synthetic-java-tls-lineage`](catalog.md#link-java-tls-options-to-selected-store-files) to link the declared paths to explicitly selected files. Relative paths require an explicit base. Substitutions, `NONE`, parent traversal and unsupported store types such as `PKCS11` leave the corresponding role deferred. The report preserves the source as properties when binding the declaration to the recorded certificate inventory.

### Find credential fields in XML configuration

Rule version 59 identifies `xml-document` by content, including files with no extension. It recognizes credential-shaped element or attribute names such as `password`, `api_key` and `client.secret`. It also examines `add`, `entry`, `property` and `param` elements with one `key` or `name` selector and either a `value` attribute or scalar text. Maven settings retain their dedicated detector.

```sh
printf '%s\n' '<configuration><add key="api_key" value="${SYNTHETIC_API_KEY}"/></configuration>' |
  dumbest-security synthetic-format
```

The worker classifies scalar values as empty, literal, reference or unclassified. Mixed content and competing text and attribute values are unclassified. Predefined and numeric character references are interpreted locally. The supported subset uses one XML 1.0 root with unprefixed ASCII names and UTF-8 or BOM-marked UTF-16. DTDs, custom entities, processing instructions and prefixed XML names yield unassessed format evidence. Limits are 8,192 input bytes, 2,048 parser events, 16 element levels, 32 attributes per element and 1,024 bytes per attribute or credential field value. Prefix-only samples receive no XML classification. The output retains fixed labels and omits the names, values and document fragments.

Use `xml-document` with `find-evidence` or pair it with `credential-value-literal` in [verified workload impact](catalog.md#trace-consumers-from-verified-occurrence-evidence). The same labels can travel through existing typed SQLCipher and PostgreSQL projections.

#### Find password evidence in XML connection strings

Rule version 60 checks the `connectionString` attribute of direct `add` entries in a `connectionStrings` document or in the `configuration/connectionStrings` section. It looks for `Password` and `Pwd` as case-insensitive option names. Options use semicolon separators. Values can be unquoted or surrounded by single or double quotes, with doubled quote characters inside a quoted value. The XML reader resolves predefined and numeric character references before examining the string.

```sh
printf '%s\n' '<connectionStrings><add name="fixture" connectionString="Server=db.example.invalid;Password=${SYNTHETIC_DB_PASSWORD}"/></connectionStrings>' |
  dumbest-security synthetic-format
```

The worker classifies the written password as empty, literal, reference or unclassified. A quoted value containing only spaces counts as a literal. Repeated password options or aliases, mixed or unsupported syntax, malformed option lists and an unresolved whole-string substitution yield unclassified evidence for that entry. In rule 60 XML observations, an unclassified value leaves other unobserved credential value classes unassessed. A comparison can still show a class when another field in the same file provides a positive match. The grammar covers direct options. External files named by `configSource`, provider-specific nested descriptors and brace-quoted values are outside this rule. The reader records syntax in the selected document and leaves runtime provider behavior and credential validity unevaluated.

Existing rules for `xml-document` and verified file reads apply. [Compare declared consumers across captures](catalog.md#compare-impact-across-two-captures) with `xml-document` and `credential-value-literal` on the same recorded occurrence. XML text, connection options and their values stay in the sealed source worker.

### Detect credential patterns in unknown text

Rule version 13 adds lexical observations to whole-file samples, including unstructured text without an extension or a recognized credential field. The worker assigns one observation per shape present in a sample.

| Shape | Observation | Snapshot bit |
|---|---|---:|
| `http_basic` | A line shaped like an HTTP Basic authorization header with a Base64 value that decodes to a nonempty username and password | 1 |
| `http_bearer` | A line shaped like an HTTP Bearer authorization header with one nonempty token | 2 |
| `compact_jwt` | Three canonical unpadded Base64url parts with a supported signing algorithm in a JSON header, a JSON object payload and a nonempty encoded signature | 4 |
| `uri_user_password` | A supported URI authority with a nonempty user and password, followed by a host | 8 |

```sh
printf '%s\n' 'Synthetic trace' 'Authorization: Bearer synthetic-marker' |
  dumbest-security synthetic-format
```

These observations describe syntax. A sample can contain placeholders or documentation examples. A JWT-shaped token can have an invalid signature or expired claims. Credential validity and access require separate evidence. The detector skips binary data, known armor and prefix-only samples. It clears the decoded bytes it owns. The output contains fixed labels and report-local sample positions. Header values, claims, usernames and token bytes stay inside the source worker.

Snapshots with matching shapes ordinarily use schema version 6. Tree reports with omissions enabled use version 7, and reports covering more than 256 entries use version 8. The `credential_patterns` string stores one hexadecimal digit per sample for the original patterns. Captures containing either WireGuard key pattern use a `~` followed by two hexadecimal digits per sample. A zero mask means that the sample contributed none of these observations. The format, field hints, filename profiles, prefix and directory coverage stay attached to the same sample position. The CLI and desktop overview count the typed observations, and both catalogs preserve them in the existing 4 KiB envelope.

#### Find URI user and password evidence in configuration

Rule version 23 recognizes a nonempty user and password before the host in HTTP(S), FTP(S), PostgreSQL, MySQL, MariaDB, Redis, AMQP and MongoDB URIs. It accepts DNS-shaped hosts, IPv4, bracketed IPv6 and optional numeric ports, plus comma-separated hosts after the user and password in MongoDB seed lists. Percent escapes must have two hexadecimal digits. The worker checks the lexical form without decoding escapes or opening a connection. Parsing stops at the path or query boundary for each candidate. Use a whole sample containing the URI in its written form. Incomplete authorities, variable expressions and strings with JSON-escaped slashes fall outside this lexical rule.

```sh
printf '%s\n' 'DATABASE_URL=postgresql://example:placeholder@db.example.invalid/config' |
  dumbest-security synthetic-format
```

In saved reports, select `credential-pattern-uri-user-password` with `find-evidence`, `credential-coverage` or the desktop overview. The stored label identifies only the shape and the sample position. The user, password, host, port and path stay in the sealed worker. Reports from rule 22 or earlier mark this shape unassessed. A verified occurrence report can supply the same label to the local workload impact query.

### Classify one synthetic local file

`synthetic-format-file PATH` opens one explicitly selected regular file and returns the same hint as `synthetic-format`. Use only a synthetic fixture on a checked local filesystem. The command accepts an absolute path or a path relative to the current directory. It requires a single-link regular file of at most 8 KiB and refuses parent traversal, symbolic links, files that are mountpoints and special files. It classifies the entire bounded sample by contents, so an extension is optional.

```sh
dumbest-security synthetic-format-file fixtures/config-references-v1.json
set -o pipefail
dumbest-security synthetic-format-file fixtures/config-references-v1.json \
  --snapshot 2026-03-01T00:00:00Z | dumbest-security from-format-snapshot catalog
```

The optional snapshot contains the observation time, rule version and typed format and credential field observations. It is the same transport used by the batch reader and the native viewer. Both output modes omit names and bytes from the selected file. Refused inputs yield an error and empty stdout. `scan` and `watch` continue to collect metadata only.

Before reading, the disposable process pins the file with a metadata handle and uses Landlock to allow read access to that inode. After reopening it read-only, the worker applies an empty filesystem ruleset and a Seccomp filter scoped to the input descriptor. The descriptor closes before classification. The worker refuses detected changes in the file identity, length, link count or recorded timestamps. These metadata checks can miss changes within the timestamp resolution of the filesystem. Production file reads still require independent review.

### Classify a list of synthetic local files

`synthetic-format-files RFC3339 -- PATH...` accepts one to 64 explicitly selected files with the same per-file requirements and 8 KiB limit as the single-file worker. Relative paths resolve from the current directory. Each file in the list must resolve to a distinct inode. The worker applies its descriptor-scoped filter before any content read and closes all inputs before classification. If any file is refused, the command returns an error and empty stdout.

```sh
set -o pipefail
dumbest-security synthetic-format-files 2026-03-01T00:00:00Z -- \
  fixtures/config-references-v1.json fixtures/scan-lineage-v1.json |
  dumbest-security from-format-snapshot overview
```

The snapshot records format and field-hint observations in the order of the supplied paths. The viewer can open the same snapshot. The graph reports partial coverage, and the snapshot omits paths and file bytes. The timestamp is the supplied observation time for the batch. The worker keeps all selected handles through the final metadata check, so a change to an earlier file can invalidate the batch after that file has been read.

### Classify a synthetic directory tree

`synthetic-format-tree RFC3339 -- DIRECTORY` discovers files recursively below one checked local directory. It considers every regular file, including hidden files and files with unfamiliar names. The snapshot orders samples by the byte-ordered traversal of names and records format and field-hint observations without paths. The graph reports partial coverage.

```sh
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z -- fixtures |
  dumbest-security from-format-snapshot overview
```

By default, the worker visits up to 256 entries below the root and reads the first 64 single-link regular files with sizes up to 8 KiB in traversal order. The worker allows up to 16 nested directory levels. Larger files and eligible files beyond the sample limit contribute separate counters and their contents stay unopened. By default, a symlink, special file or regular file with multiple hard links causes the whole batch to be refused. Mount crossings, depth or entry budget violations and detected changes cause refusal in every mode. An explicitly selected root can itself be a checked local mount.

The basic directory snapshot uses schema version 2. `tree_coverage` gives counts for entries visited, files classified, files skipped for size and files skipped after the sample limit. Empty trees and trees with only oversized files can produce a snapshot with zero classifications. The CLI `overview` query and the native snapshot viewer show those counts. The snapshot reader also accepts version 1 for the explicit-file and anonymous-pipe workflows.

Store and reopen these reports through the [encrypted catalog](catalog.md#store-synthetic-format-reports) or the [isolated PostgreSQL broker](postgres.md#synthetic-format-reports).

The worker walks from pinned directory descriptors under a read-only Landlock rule scoped to the root. After selecting files across the tree, it checks each directory's recorded version against its path. It then narrows the rules to the pinned file inodes before opening them for reading. It checks the metadata of directories and skipped files before reading and checks every handle again before returning the batch. Skipped files and directories keep metadata-only handles. The descriptor filter permits `fstat` and `close` on those handles.

The worker also compares the mount table before selecting files, before reading and after reading. A mount change at, above or below the selected root, or a failed mount-table read, invalidates the batch. A refused batch clears any samples already read. The checks are observations of a live filesystem and can miss changes that occur and revert between them. This command is limited to synthetic inputs pending independent review.

### Count unsupported entries in a synthetic tree

Use `--skip-unsupported` to classify the eligible files in a synthetic tree that also contains symbolic links, regular files with multiple hard links, or special entries such as FIFOs, sockets and devices.

```sh
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z \
  --skip-unsupported --with-profiles --after-sample 0 -- "$synthetic_dir" |
  dumbest-security from-format-snapshot overview
```

The worker retains metadata-only handles for these entries and checks them for changes. It never follows symbolic links or opens the contents of omitted entries. Entries that cannot be pinned or checked safely still cause refusal. Omissions count toward `entries_visited` and the entry budget. The cursor counts only eligible files.

Reports with this option include `tree_skips` with `symlinks`, `special` and `hard_links` counts, including zero counts. `hard_links` counts omitted directory entries, so two names for one inode count twice. The CLI, native desktop and both catalogs retain these counts in the existing 4 KiB report envelope. This option can be combined with filename profiles, header sampling, credential pattern observations and directory pagination.

### Continue through the eligible files in a synthetic tree

Use `--after-sample 0` to request the first page with a continuation position. When `tree_window.next_after` contains a number, pass it to `--after-sample` on the following call with the same root and options. A null cursor indicates the end of the eligible files observed on that call. The example uses a synthetic directory with more than 64 eligible files.

```sh
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z \
  --with-profiles --after-sample 0 -- "$synthetic_dir"
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z \
  --with-profiles --after-sample 64 -- "$synthetic_dir" |
  dumbest-security from-format-snapshot overview
```

Each call rechecks the full tree within the configured entry budget and the depth limit. It opens only the next 64 eligible files. `after_sample` counts eligible files before the page and `skipped_sample_limit` counts those after it. Oversized files count separately unless `--with-headers` makes them eligible. A position beyond the observed eligible count is refused. Reuse an offset only on a stable tree. Insertions, removals and renames can shift positions between calls.

Paged reports usually use schema version 5, version 6 when credential patterns are observed, or version 7 with `--skip-unsupported`. The wider tree reports described below use version 8. They retain the existing 4 KiB pipe and storage limit. `samples` lists the format labels. The hexadecimal digit for each sample in `credential_value_kinds` records any credential value classes. The CLI overview, native desktop and both catalogs show the window alongside the existing coverage. Sample IDs belong to one page and coverage remains partial. Older snapshots can still be read.

### Set an entry budget for a wider synthetic tree

Use `--max-entries N` to set the budget from 1 to 1,024 entries. It counts every directory entry beneath the selected root, including directories, entries preceding a sample window and any omitted files. Pass the same budget when continuing a page. Finding another entry after the budget is used causes refusal without a report.

```sh
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z \
  --max-entries 1024 --after-sample 0 -- "$synthetic_dir"
```

Version 8 records between 257 and 1,024 visited entries and retains the same coverage, window and omission fields. The report stores the observed count. Trees with fewer entries retain their earlier schema. Each page still classifies at most 64 files and repeats the metadata and mount checks. If the worker cannot retain and seal all the necessary descriptors within the operating system limits, it refuses the report.

### Combine filename and content observations

Add `--with-profiles` before `--` in `synthetic-format-files` or `synthetic-format-tree` to record filename routing hints alongside byte-based format evidence. Use the same synthetic inputs and limits as above.

```sh
set -o pipefail
dumbest-security synthetic-format-files 2026-03-01T00:00:00Z --with-profiles -- \
  fixtures/config-references-v1.json |
  dumbest-security from-format-snapshot overview
```

Both observations refer to the same selection in the sealed reader. The registry sees the normalized path inside the worker, so contextual rules like `.aws/config` still apply. A sample with a `.kdbx` name and JSON content can contribute both the `keepass` routing hint and the `json-object` format. A file without a matching name still contributes its content evidence. The graph records the versioned profile and format labels separately on the same batch-local occurrence.

Filename profiles alone use snapshot schema version 3. `filename.registry_version` identifies the routing rules. `filename.profiles` has one entry per sample in the same order as `samples`, with `null` for an unmatched path. Tree reports retain `tree_coverage`. Paths, filenames and sample bytes stay inside the worker. Occurrence IDs are local to the report. Coverage stays partial, and ordinary `scan` and `watch` still collect metadata only. The CLI, native viewer and both catalogs continue to read snapshots using versions 1 and 2.

### Recognize headers in oversized files

Pass `--with-headers` to the synthetic directory command to include the first 8 KiB of larger files in the same 64-file sampling budget. Small files keep the whole-file checks. The worker checks the size and version of each pinned file both before and after the read.

```sh
set -o pipefail
dumbest-security synthetic-format-tree 2026-03-01T00:00:00Z --with-headers --with-profiles -- fixtures |
  dumbest-security from-format-snapshot overview
```

In a prefix, the worker checks supported binary headers and armor markers. For age files it checks the envelope framing described above. An unrecognized prefix receives the label `unrecognized-header`. The worker parses credential fields only in whole-file samples. Schema version 4 was introduced in rule version 10. It records one bit per sample in the 16-character hexadecimal `prefix_mask`. The least significant bit corresponds to sample 0. It packs `credential_value_kinds` into one hexadecimal digit per sample in sample order and retains any filename profiles and directory counts. The graph records a versioned `prefix-sample` observation alongside the format label. The CLI overview, native viewer and catalog listing report how many samples were prefix-only.

A [verified occurrence header](catalog.md#observe-headers-in-larger-files) uses snapshot schema 9 with exactly one prefix sample. Its labels can be reviewed and attached to the recorded occurrence. Credential coverage stays unassessed for that sample.

The option changes which files can fill the sampling budget. In traversal order each eligible file uses one slot, including larger files. Keep the same header setting when continuing a paged capture. The directory report counts further eligible files as skipped at the sample limit. Coverage remains partial. Both catalogs read older snapshots and preserve the new observations.

## Query a synthetic format batch

`synthetic-formats` takes an RFC3339 observation time and an ordinary read-only query. Its anonymous input pipe starts with a JSON header line of up to 1 KiB. The required `schema_version` is 1. `sizes` gives the byte lengths of one to 64 samples, each at most 8 KiB. Concatenate the raw samples immediately after the header newline. A zero-byte sample is valid. Unknown header fields, duplicate fields and lengths that disagree with the input cause refusal of the whole batch.

```sh
printf '%s\n%s' '{"schema_version":1,"sizes":[12]}' '{"token":42}' |
  dumbest-security synthetic-formats 2026-01-03T00:00:00Z catalog
```

The graph uses batch-local occurrences such as `sample.00`. Every occurrence has a versioned format observation, including opaque and malformed data. Recognized credential fields add a hint and a separate observation per value kind present in the sample. The graph records the supplied batch as the source with partial coverage. `overview` counts these observations by their fixed labels. The command keeps sample contents in the sealed worker and returns query results on stdout.

Use the `snapshot` query to stream a separate metadata projection to `from-format-snapshot overview` or to the native viewer. It carries the schema and rule versions, the observation time and an ordered array of format and hint pairs. The reader limits this record to 4 KiB, checks the rule version and refuses impossible pairs such as an opaque sample with a field hint. Give the format worker only synthetic samples and run the viewer with a trusted local Wayland compositor.

```sh
set -o pipefail
printf '%s\n%s' '{"schema_version":1,"sizes":[12]}' '{"token":42}' |
  dumbest-security synthetic-formats 2026-01-03T00:00:00Z snapshot |
  dumbest-security-desktop --format-snapshot
```

Run `cargo bench --offline --locked -p ds-discovery --bench formats` for the label experiment. A sealed child compares the four confusion counts to an explicit oracle for each of 10,000 batches. Only exit status is observed. Timing includes startup. On the original 14 fixtures, rule v3 addresses the YAML and access_token misses. One documentation false positive remains. A separate set of 16 additional examples has one false positive and two misses. The corpus is too small to estimate real-world accuracy.

### Find samples by recorded evidence

Use `find-evidence LABEL` with `from-format-snapshot` or `synthetic-formats`. The query returns the matching sample IDs and all their recorded observations. Labels are exact and independent of the stored rule version. Examples include `encrypted-pkcs8-der`, `potential-credential-field`, `credential-value-literal`, `credential-pattern-http-bearer` and `prefix-sample`. Use the label after `format.vN.` in a catalog observation.

```sh
set -o pipefail
dumbest-security get-format "$catalog_dir" "$key_dir" domain.synthetic 91 |
  dumbest-security from-format-snapshot find-evidence credential-pattern-http-bearer
```

In the desktop explorer, select a format or credential observation in the overview to filter the adjacent catalog. The filter applies before paging. Select the same observation again or use **Clear filter** to see all samples. The result retains partial coverage, including when there are zero matches. Each sample ID is local to the opened report.

### Check coverage of a credential evidence rule

Use `credential-coverage LABEL` with `from-format-snapshot`, `from-format-lineage` or `synthetic-formats`. It accepts a credential field, value kind or lexical pattern label. For every sample in the report it gives one status.

| Status | Meaning |
|---|---|
| `observed` | This sample carries the requested observation. |
| `no_match` | The report's rule could assess this sample and recorded no match. |
| `unassessed` | A reason identifies the limit of assessment for this rule and sample. |

```sh
set -o pipefail
dumbest-security get-format /ABS/CATALOG /ABS/KEYS domain.synthetic 91 |
  dumbest-security from-format-snapshot credential-coverage potential-credential-field
```

For example, prefix-only and opaque samples are unassessed for credential fields and lexical patterns. A `document-limit` sample is unassessed for credential fields, but its independent lexical analysis can yield an observation or no match. The query also accounts for the rule version. A capture recorded before value kind observations were added can still report a potential field and leave the value kind unassessed.

Starting with rule version 53, whole samples recognized as age, Ansible Vault or encrypted PKCS#8 report `encrypted_content`, including a PEM containing both a certificate and an encrypted PKCS#8 key. The reason follows from the visible structure. It provides no assessment of the protected payload. Prefix-only samples retain their header-only reason. Earlier snapshots retain their original assessment, and an ambiguous container label or private-key header alone does not establish this reason.

For `sops-document` samples from version 55 onward, a matching cleartext observation is **Observed**. Other credential rules are **Unassessed · Encrypted content** because the same document also carries encrypted values.

Directory omissions and files outside the window appear in the report's coverage counts. The sample rows represent only the supplied report, and coverage remains partial. A no-match result provides no guarantee about credentials that the recorded rule would miss. In the native explorer, selecting a credential observation shows the three counts for the full report alongside the matching sample rows.

Use a returned sample position to [attach declared workload references to that saved format capture](catalog.md#attach-workload-references-to-a-format-capture). The linked report opens in the same explorer with the format observations and declared dependency paths.

### Compare two synthetic captures

`synthetic-formats-between EARLIER_AT EARLIER_PATH LATER_AT LATER_PATH changes` compares the recorded observations on two explicitly selected synthetic files of up to 8 KiB each. Both files are read through one sealed worker. The worker checks their versions and closes both descriptors before classifying either file.

For saved reports, pass two compact `get-format` results on an anonymous pipe, earlier first. Supply the zero-based sample position in each report. Both samples must be complete. Capture times must increase when compared as instants, including timezone offsets. A prefix-only sample or missing position causes refusal. By default, both samples must use the same detector rule version.

```sh
set -o pipefail
{
  dumbest-security get-format "$catalog_dir" "$key_dir" domain.synthetic 91 &&
  dumbest-security get-format "$catalog_dir" "$key_dir" domain.synthetic 92
} | dumbest-security compare-format-snapshots 1 0 changes
```

The result groups fixed labels into observations seen earlier only, later only, and in both. For credential observations seen on one side, `credential_evidence_changes` shows the status of each sample. The other sample can have `no_match` or be `unassessed` with a reason. For example, a document limit on the later sample leaves its structured credential fields unassessed. The independent lexical rule can still return no match for an HTTP Bearer shape on that sample. The desktop displays both statuses alongside the credential label.

The pairing records the operator's selection and coverage stays partial. Credential equality, rotation, file identity and provenance require separate evidence. Use `snapshot` in place of `changes` to stream the selected observations to `dumbest-security from-format-comparison changes` or `dumbest-security-desktop --format-comparison`. The comparison snapshot is limited to 1 KiB and carries the two capture times and positions, the shared rule version and the selected format and credential observations. Readers derive the statuses from those fields, including when reopening older comparison snapshots. Paths, source values and observations from the other samples stay out of the comparison.

### Open captures from different detector rules

Pass `--allow-different-rules` after the two sample positions to open a pair of archived captures with different detector rules.

```sh
set -o pipefail
{
  dumbest-security get-format "$catalog_dir" "$key_dir" domain.synthetic 91 &&
  dumbest-security get-format "$catalog_dir" "$key_dir" domain.synthetic 92
} | dumbest-security compare-format-snapshots 1 0 --allow-different-rules changes
```

The version 2 result lists `recorded_earlier` and `recorded_later` with the detector version of each capture. It sets `comparability` to `different_detector_rules` and withholds evidence differences. A missing label may reflect the rules used to produce the capture. The desktop displays the two recorded lists and their versions. The chronology follows capture times, so a later report can use an older detector version.

Use `snapshot` to store the version 2 pair in the comparison catalog. It fits the same 1 KiB transport limit and the same readers reopen it. Pairs from a shared detector version use version 1 and support the evidence comparison above.

## Stable directory checks and candidate budgets

Before returning observations for a directory, the Linux walker looks the directory up again under the verified parent (or from the original root path) and compares the device, inode, modification time and change time. A mismatch or failed lookup discards the candidates collected in that subtree, stops enumeration and marks coverage partial. Counts still include attempted visits. This check can miss changes between checks, changes on filesystems with coarse timestamps and in-place changes to file contents. A scan is never an atomic filesystem snapshot.

When capturing file versions, the walker also reopens each candidate with a recorded version through a metadata-only descriptor. It checks size, device, inode, mount identity, birth time, modification time and change time again before returning the scan. A failed check drops that candidate and marks coverage partial. If cancellation or the deadline interrupts these checks, unconfirmed candidates retain metadata evidence only. Files with unavailable version attributes remain eligible for ordinary metadata inventory.

`scan --max-candidates N` bounds distinct routed paths independently of entry, time, depth, logical length and memory budgets. Reaching the limit exactly is allowed. A further distinct match stops traversal and sets `budget_exhausted`. The catalog and transport modes cap this budget at 19,999 to leave one graph slot for the source. A partial result can be saved with exit code 2. Directory enumeration order is filesystem dependent. Never use a partial subset to infer which paths disappeared.
