# Reference resolution, lifecycle and governance (Rust draft)

## Static reference resolution

The pure resolver in ds-lineage accepts adapter-assigned opaque reference keys, reference kind, explicit scope and validated graph endpoints and evidence. It matches within a single scope and reference kind. Repeat bindings to the same target count once. Multiple distinct targets are ambiguous and missing bindings remain unresolved. A unique match proposes an inferred `REFERENCES` edge with request and binding observation IDs. The caller assigns the assertion time, preserves the evidence and revalidates the graph. The original graph supplies the domain and both evidence endpoints. Static references leave actual use and authentication unverified.

## Try a sealed configuration batch

Pass the synthetic fixture over an anonymous pipe. The `references` command reports the resolution of each recognized slot. `impact` and `lineage` query the same computed graph.

```sh
cat fixtures/config-references-v1.json |
  target/debug/dumbest-security synthetic-config-refs 2026-03-01T00:00:00Z references
cat fixtures/config-references-v1.json |
  target/debug/dumbest-security synthetic-config-refs 2026-03-01T00:00:00Z impact asset.1
```

The version 1 input supplies target types in order, binding declarations and workload configurations. Each binding names a positive numeric scope, a 1-based position in `targets` and a synthetic environment-style name. Each workload names its scope and provides an array of synthetic configuration strings in slot order. `${NAME}` is recognized only when it occupies the entire slot. The name starts with an ASCII letter or underscore and can continue with ASCII letters, digits or underscores. Matching preserves case. Other strings containing `$` are reported as unsupported slots. Remaining strings contribute to an aggregate literal count. Workload and slot numbers start at 1.

Names are assigned opaque keys inside the worker. Results contain generated IDs, allowlisted types, resolution states and evidence IDs. Input names, literals and expressions stay in the worker. An unambiguous resolution with complete evidence adds an inferred edge to the preview. Unresolved and ambiguous requests remain visible. The graph records unknown coverage because the batch describes only the supplied configuration. The command performs no shell evaluation, environment lookup, file access or persistence after receiving input. It applies the existing sealed worker controls before reading stdin. The example uses synthetic inputs exclusively. Live configuration adapters remain pending.

The batch limit is 64 KiB, with up to 64 targets, 64 workloads, 256 binding declarations and 256 total configuration slots. Individual values are limited to 512 UTF-8 bytes and binding names to 128 ASCII bytes. An ambiguous resolution lists at most 16 targets with the total and a truncation flag.

## Trace Secret references in synthetic Kubernetes manifests

`synthetic-kubernetes` accepts a JSON manifest, one YAML manifest, a YAML stream of manifests, or a single `v1/List` through an anonymous stdin pipe. Use a bundle deliberately assembled from one synthetic cluster. The worker resolves references in memory and has no cluster client.

```sh
cat fixtures/kubernetes-references-v1.yaml |
  dumbest-security synthetic-kubernetes 2026-03-01T00:00:00Z references
cat fixtures/kubernetes-references-v1.yaml |
  dumbest-security synthetic-kubernetes 2026-03-01T00:00:00Z impact asset.1
```

The adapter reads `v1/Secret` and Pod specs from v1 Pods, apps/v1 Deployments, StatefulSets, DaemonSets and ReplicaSets, and batch/v1 Jobs and CronJobs. It follows `env[].valueFrom.secretKeyRef`, `envFrom[].secretRef`, Secret and projected Secret volumes mounted by a container, and Pod `imagePullSecrets`. Regular, init and ephemeral containers contribute environment and mount references. A volume's explicit `items` selects individual keys.

For a literal `subPath`, the worker matches the paths declared in `items`. A directory selects entries beneath that directory. With implicit filenames, a flat subpath selects a key of the same name. When a projected Secret is supplied, its key inventory determines whether it contributes that implicit filename. A whole-volume mount in the same workload still contributes the whole declared selection. References from `subPathExpr` retain the Secret's position with status `mount_path_unresolved` and carry no inferred dependency edge. The worker keeps mount paths and expressions inside the sealed adapter. The report describes declared source selections, since projected source precedence and runtime mounts require separate evidence.

The adapter also reads `spec.tls[].secretName` in `networking.k8s.io/v1` Ingress. Each nonempty name produces an `ingress_tls` reference to the whole Secret in the Ingress namespace. A TLS entry with an omitted or empty `secretName` supplies no explicit reference. The report treats the Secret as supplied when the object is present in the bundle. This is evidence of a declaration and the object inventory. Hostnames, certificate contents and private key material stay outside the report.

Resolution matches the exact Secret name within the workload namespace. Missing namespaces use `default`. Key selection checks whether a string entry was declared in the supplied Secret's `data` or `stringData` map. Whole-Secret selections depend on the object alone. Requests report whether the Secret was supplied, whether a requested key was declared and whether the manifest marked the selection optional. Duplicate supported objects in the same kind and namespace cause refusal. Omitting a Secret from the input does not establish that it is absent from a cluster.

The output uses opaque asset and workload IDs numbered in input order within each type. It contains fixed location labels, optional flags, resolution states and evidence IDs. It omits Secret names, namespace names, keys, values, runtime paths and image names. Queries over the same derived graph include `overview`, `catalog`, `lineage` and `impact`. Resolved links are inferred and coverage is unknown. The input describes declarations, with no cluster admission, runtime consumption or credential validity evidence.

The worker bounds input at 64 KiB, with up to 64 objects, 512 Secret bindings and 512 requests. The whole-Secret binding counts once per object. Each distinct entry contributes a separate key binding. Inputs with duplicate mapping keys, excessive nesting, YAML tags, anchors, aliases, directives or merge keys are refused. Names and values stay in the sealed source adapter.

### Open the Kubernetes report in the desktop explorer

```sh
set -o pipefail
cat fixtures/kubernetes-references-v1.yaml |
  dumbest-security synthetic-kubernetes 2026-03-01T00:00:00Z snapshot |
  dumbest-security-desktop --kubernetes-snapshot
```

The [versioned projection](../fixtures/kubernetes-snapshot-v1.json) keeps numeric positions for namespaces, Secret names and keys. These positions are local to the report. Captures that include an Ingress use [schema version 2](../fixtures/kubernetes-ingress-tls-v2.json) to distinguish Ingress declarations from Pod specs, including Ingress objects without a named TLS Secret. The CLI and desktop recheck scope, order and reference shape and then recompute resolution and inferred links. Use `from-kubernetes-snapshot references` to print the same findings, or `from-kubernetes-snapshot impact asset.1` to rerun an impact query. Snapshot export and import use anonymous pipes. The desktop shows missing Secrets and keys separately and links workload and Secret IDs to the lineage and impact views.

Use the [encrypted catalog](catalog.md#store-synthetic-kubernetes-reference-reports) or the [isolated local PostgreSQL adapter](postgres.md#synthetic-kubernetes-reference-reports) to keep a report and reopen it in a later session. Reports retain capture time and received evidence. A valid report shape does not authenticate its producer.

### Trace Secrets from recorded manifest files

Capture an explicitly selected directory and look for the `kubernetes-manifest` label in its verified reads. The format review returns the original scan ordinal for each match.

```sh
set -o pipefail
dumbest-security capture-formats DB KEYS domain.synthetic SCAN SAMPLE -- ./synthetic-root
dumbest-security review-occurrence-formats DB KEYS domain.synthetic SCAN \
  --evidence kubernetes-manifest | jq -r '.items[].position.ordinal'

dumbest-security observe-occurrence-kubernetes DB KEYS domain.synthetic SCAN OBSERVED_AT \
  -- occ.00000 ./synthetic-root/ingress occ.00001 ./synthetic-root/secret |
  dumbest-security from-kubernetes-snapshot references
```

Give each occurrence its original path and select manifests from the same synthetic cluster and capture. The versioned worker reads up to 64 KiB across the exact approved files and resolves references across that bundle. A replaced or modified file requires a new capture. The version 4 snapshot records the capture sequence and selected file ordinals in input order. Each Secret and workload carries a zero-based position in that file list. The CLI and desktop show occurrence numbers for both ends of a reference whenever their declarations were supplied. A reference with a missing key can still show the file that declared the Secret object. Version 3 reports retain bundle-level provenance when reopened. Both report archives accept the redacted snapshot.

#### Trace public TLS certificates through a Secret

When a recorded bundle includes a Secret of type `kubernetes.io/tls`, the worker accepts a certificate-only PEM bundle of up to twelve entries from `stringData.tls.crt`, or base64-encoded PEM from `data.tls.crt` when the literal field is absent. It reports separately when the certificate field is missing and when the supplied content is unavailable for analysis. An unresolved Ingress reference still reports a missing Secret. The parser leaves `tls.key` opaque. Certificates in other Secret types remain outside this projection.

The `references` result lists the Secret ID and its saved file occurrence under `tls_secrets`. An observed certificate receives a capture-local ID such as `certificate.1.1`, its validity dates and its window at the supplied observation time. Version 9 snapshots also retain the numeric position of the certificate field. Run `from-kubernetes-snapshot impact certificate.1.1` to find workloads that selected that field or referenced the whole Secret for a use such as Ingress TLS. The graph keeps Secret-wide impact separate so workloads selecting other keys still appear when querying the Secret itself.

The desktop exposes the same positions and links under **TLS certificates**. Reports that predate certificate field positions retain their original Secret-level impact. Both archives can reopen the reports after the original manifests are removed. Certificate trust, key correspondence and runtime use require separate evidence.

### Trace registry credentials to image-pull workloads

The recorded Kubernetes reader recognizes the built-in `kubernetes.io/dockerconfigjson` and `kubernetes.io/dockercfg` Secret types. It uses their `.dockerconfigjson` and `.dockercfg` fields, takes a supplied `stringData` value before `data`, and decodes Base64 only for the selected `data` value. Pod image-pull references resolve within their own namespace. [Kubernetes Secret types](https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/configuration/secret.md#docker-config-secrets) · [Kubernetes image-pull references](https://github.com/kubernetes/website/blob/main/content/en/docs/concepts/containers/images.md#specifying-imagepullsecrets-on-a-pod).

The version 6 snapshot records the Secret position, source file occurrence, configuration type and one of three statuses. A missing field is `missing`. Invalid encoding, unsupported JSON shapes and samples over 8 KiB are `unavailable`. An observed configuration contributes a registry entry count and closed credential-shape labels from its entries. A configuration with an explicit empty registry map has zero entries. The reader examines the registry entries and keeps selector names and credential values inside the sealed worker.

```sh
dumbest-security observe-occurrence-kubernetes DB KEYS domain.synthetic SCAN OBSERVED_AT -- \
  SECRET_OCC /path/to/synthetic-secret.json POD_OCC /path/to/synthetic-pod.json |
  dumbest-security from-kubernetes-snapshot references
```

`registry_secrets` lists each Secret and the distinct workloads with a resolved declaration under `imagePullSecrets`. The user can open the Secret's impact or the workload's lineage from **Registry credentials** in the desktop. Impact from a Secret includes its other declared references. The evidence describes the supplied manifest's syntax and static consumers. Use independent runtime evidence to establish registry selection and authentication. SQLCipher and the isolated PostgreSQL broker can store and reopen the same snapshot.

### Trace image-pull Secrets through ServiceAccounts

Include the ServiceAccount manifest in the same version-approved selection as the workload and Secret manifests. A Pod spec with an empty or omitted `imagePullSecrets` list can inherit the supplied account's pull references. The reader selects the named account within the workload namespace, or `default` when the Pod supplies no name. A nonempty Pod list takes precedence. [Kubernetes ServiceAccount admission](https://github.com/kubernetes/website/blob/main/content/en/docs/reference/access-authn-authz/service-accounts-admin.md#serviceaccount-admission-controller).

Version 7 snapshots carry the contributing account's report-local position and file occurrence. The references view distinguishes `service_account_image_pull` from `image_pull` and identifies named and default selections. It includes a missing Secret when the supplied account names one outside the manifest inventory. When the selected account is absent or contributes no pull declarations, the reader adds zero inherited references. A ServiceAccount's token-mount setting is independent of this rule.

```sh
dumbest-security observe-occurrence-kubernetes DB KEYS domain.synthetic SCAN OBSERVED_AT -- \
  ACCOUNT_OCC ./service-account.json SECRET_OCC ./registry-secret.json POD_OCC ./workload.json |
  dumbest-security from-kubernetes-snapshot references
```

Impact and registry-credential review include these inferred pull consumers. CLI and desktop keep the workload, Secret and account file occurrences visible. Version 8 comparisons preserve the inheritance evidence. Moving a pull reference between the Pod spec and its account changes the reference location. The registry comparison continues to align the effective image-pull workload when both declarations target the same Secret. The reports describe the supplied manifests and the admission rule. Actual Pod admission and image pulls require runtime evidence.

### Compare two synthetic Kubernetes captures

Select two local manifest bundles assembled from the same synthetic cluster and supply their capture times in chronological order. The comparison time must be at or after the later capture.

```sh
dumbest-security synthetic-kubernetes-between \
  2026-03-01T00:00:00Z fixtures/kubernetes-references-v1.yaml \
  2026-03-02T00:00:00Z fixtures/kubernetes-references-later-v1.yaml \
  2026-03-03T00:00:00Z changes
```

Inside the sealed worker, workloads align by namespace, API version, kind and name. References align within each matched workload by Secret name, selected key and location type. The comparison preserves duplicate counts and pairs references with the same optionality first. Reordering objects and selectors leaves the counts unchanged. A change in reference target or location type yields an earlier-only reference and a later-only reference. A change in optionality or in the supplied Secret or key's availability revises the reference in place. Workloads observed in only one capture appear separately. Comparisons including an Ingress capture use schema version 2 and preserve the versions of their endpoints. The comparison describes the supplied declarations, with runtime use, object continuity and Secret value changes unknown.

```sh
set -o pipefail
dumbest-security synthetic-kubernetes-between \
  2026-03-01T00:00:00Z fixtures/kubernetes-references-v1.yaml \
  2026-03-02T00:00:00Z fixtures/kubernetes-references-later-v1.yaml \
  2026-03-03T00:00:00Z snapshot |
  dumbest-security-desktop --kubernetes-comparison
```

The [paired report](../fixtures/kubernetes-comparison-v1.json) retains both redacted snapshots and a numeric alignment between their positions. The desktop rederives the changes and opens the lineage and impact views for each capture. For CLI replay, replace the desktop command with `dumbest-security from-kubernetes-comparison changes`. Query either capture using `earlier references`, `later impact asset.3` or another snapshot query. The paired workflow uses anonymous pipes. Store the comparison in the [encrypted catalog](catalog.md#store-synthetic-kubernetes-comparisons) or through the [isolated PostgreSQL worker](postgres.md#synthetic-kubernetes-comparisons) to reopen it in a later session.

Versions 7 and 8 preserve registry credential evidence when either endpoint contains it. The `registry_changes` result aligns supplied Secrets by the saved namespace and name pairs. It shows evidence available on one side, changes in the configuration type, status, entry count or credential shapes, and changes to the distinct image-pull consumers. Workloads pair through the recorded workload alignment. The result retains each side's Secret and workload file occurrences.

Version 8 snapshots identify both literal subpath and unresolved subpath-expression references and can include the existing recorded-file, TLS, registry and ServiceAccount evidence. Version 9 comparisons preserve those location types for both endpoints. Version 10 comparisons preserve the certificate field positions from version 9 snapshots. Changing the selected key changes the declared reference. Expressions remain unresolved during replay.

Open **Registry credential changes** in the desktop to inspect the paired evidence or navigate to either capture's impact and lineage. Use `earlier references` or `later references` for the whole endpoint inventory. Agreement describes the recorded credential shapes and associations. Rotation and authentication require separate evidence.

On replay, a paired report with a version 4 endpoint includes the available workload and Secret file occurrences in the changes for that endpoint.

### Compare recorded Kubernetes captures

Select the original file occurrences from two [recorded manifest bundles](#trace-secrets-from-recorded-manifest-files). Use captures from the same synthetic cluster and give each bundle its observation time. For changed files, keep an earlier version at the path recorded by its capture.

```sh
dumbest-security compare-occurrence-kubernetes DB KEYS domain.synthetic \
  EARLIER_RUN EARLIER_AT LATER_RUN LATER_AT COMPARED_AT changes \
  -- occ.00000 ./earlier/ingress occ.00001 ./earlier/secret \
  -- occ.00001 ./later/ingress occ.00002 ./later/secret
```

The catalog verifies both captures' order and every selected file version before the isolated worker starts reading. An unchanged path selected on both sides is checked against both captures and read once. Each selection is limited to 64 KiB, with up to 64 distinct paths across the pair. The worker matches declarations by name inside the approved bundles. The report keeps the capture sequence and the original file occurrences of the workload and any supplied Secret on each side.

Use `snapshot` instead of `changes` to pipe the comparison to `from-kubernetes-comparison`, the native desktop or either comparison archive. The archived report remains available after the source files move. The result describes changes in declarations and availability in the selected files.

For version 5 endpoints, the `changes` result includes `tls_changes` when certificate evidence differs. The comparison aligns supplied Secrets using the recorded namespace and name pairs. It sorts validity intervals and preserves duplicate counts. If the intervals agree, it compares their validity windows at the two saved observation times. A Secret can show an expiry while its declared references stay unchanged. An aligned Secret with an older report can appear with an omitted certificate status. A one-sided row shows the evidence available for that capture.

Each TLS row carries the available Secret file occurrences and the Ingress objects that declare a reference to that Secret in each capture. The desktop shows these under **TLS evidence changes** and opens impact for the selected certificate in that capture. Use `earlier references` or `later references` to inspect the full certificate evidence in the CLI. Certificate positions belong to their original capture. A version 5 comparison can establish that validity dates match.

A recorded comparison includes exact certificate positions when at least one aligned Secret has parsed public certificates in both captures. Schema version 6 introduced these positions. Versions 7 and 8 retain them alongside registry evidence and ServiceAccount pull provenance. The isolated worker compares the complete decoded certificate bytes for those Secrets. The `tls_certificate_matches` field lists the earlier and later Secret positions and the one-to-one positions of exact matches within their PEM bundles. It preserves duplicate certificate entries and matches through changes in PEM order or base64 framing. An empty `identical` list means both bundles were observed and shared zero exact matches. The CLI reports a change in certificate contents even if the validity dates agree. The desktop identifies exact matches and entries seen only in one bundle. These observations refer to the supplied manifest files. Runtime rotation, deployment and key use remain unknown.

## Lifecycle

The pure Rust lifecycle evaluator takes an explicit RFC3339 evaluation time and a configurable warning horizon. It distinguishes absent/partial validity, before recorded start, within recorded window, approaching recorded end and recorded end passed. It does not establish active status, successful use, revocation or actual rotation. No ambient clock or remote verification. Certificate validity is assessed only from recorded version intervals; the [synthetic public certificate projection](pki.md) supplies these fields only in the sealed test process.

## Governance

Policy `builtin.v2` reports incomplete coverage, unlinked occurrences, reuse assertions, certificate validity gaps and recorded expiry. A logical asset needs a direct declared or confirmed MANAGED_BY assertion. A location review and an inferred manager cannot satisfy that rule. A rotation can yield a review of a recorded occurrence and a review of a recorded consumer of the earlier version. Each gives the first matching example in canonical ID order. A reference, a consumer of the later version or an asset-level link cannot establish consumption of an earlier version.

The explicit evaluation time limits observations and relationship claims. Effective intervals include the start and exclude the end. Coverage, certificate windows and structural membership come from the supplied snapshot. They cannot establish historical presence or current use. Findings preserve separate confidence, evidence IDs and relationship IDs for rotation and consumption. Up to 16 subject observations give context with an explicit truncation flag. These observations cannot prove absence. The default result retains 1,000 findings and reports the total. Findings do not establish active status, force rotation or trigger remediation. [Local review annotations](catalog.md) remain separate. Suppression, notifications and broader rules remain open.

## Identity and reference previews

`demo identity occ.copy` returns the recorded source, asset, version, ordinal and up to 100 other occurrences of that same version. A metadata scan has unknown versions. The SDK returns an empty peer list and requires identity review in this case. It never groups missing IDs, reused values or similar paths into one identity.

The encrypted catalog also provides `identity-at` and `compare-identities` for explicit declarations at a chosen effective time and journal sequence. These queries preserve the original scan and show the supporting declaration event. [Catalog examples](catalog.md#resolve-and-compare-declarations)

The Rust `references::preview` function takes a selected batch of requests and the supplied bindings. It recomputes proposed endpoints from scoped evidence, marks each edge inferred, preserves observation IDs and validates the whole graph with the original domain and evidence mode. An unresolved, ambiguous, truncated, duplicate or backdated claim rejects the batch. The caller retains the original graph. Preview neither persists changes nor authenticates an assertion. Consumers must ensure the binding set is complete for the selected scope.
