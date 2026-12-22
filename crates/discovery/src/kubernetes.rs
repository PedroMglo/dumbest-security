//! Read declared Secret references from one synthetic Kubernetes bundle.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod comparison;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod registry;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod service_accounts;
mod volume_mounts;

use crate::manifest_document::{self as document, Value};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use comparison::{inspect_pair, inspect_recorded_pair, RecordedPairSelection};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_domain::{
    formats::lineage::RecordedFormatSources,
    kubernetes::{ObjectSources, TlsCertificates, TlsEvidence},
};
use ds_domain::{
    formats::{CredentialValueKind, CredentialValueKinds},
    graph::timestamp,
    kubernetes::{self, Id, Location, Snapshot, WorkloadKind, MAX_OBJECTS, MAX_RECORDS},
};
use ds_isolation::PipeGuard;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ds_pki::der_format::{decode_certificate_pem, PemCertificate};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub const MAX_INPUT: usize = kubernetes::MAX_INPUT_BYTES;

pub fn snapshot_pipe(guard: PipeGuard<'_>, at: &str) -> Option<Snapshot> {
    timestamp(at).ok()?;
    let buffer = Zeroizing::new(guard.read(MAX_INPUT)?);
    let documents = document::decode(std::str::from_utf8(&buffer).ok()?)?;
    parse(&documents)?.project(at, &mut Positions::default())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn snapshot_recorded(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    at: &str,
) -> Option<Snapshot> {
    use ds_domain::wire::Object;

    const MAX_SOURCE_BYTES: usize = 1024;
    timestamp(at).ok()?;
    if !kubernetes::recorded_sizes_fit(guard.file_sizes()) {
        return None;
    }
    let mut buffers =
        crate::formats::sample_buffers(guard.sample_buffer_sizes(), |_| MAX_INPUT + 1)?;
    let mut context = [0; MAX_SOURCE_BYTES + 1];
    let (lengths, context_len) =
        guard.read_into_with_context(buffers.iter_mut().map(Vec::as_mut_slice), &mut context)?;
    let Object(sources): Object<RecordedFormatSources> =
        serde_json::from_slice(context.get(..context_len)?).ok()?;
    if sources.ordinals.len() != buffers.len() {
        return None;
    }
    let documents = decode_recorded_files(&buffers, lengths)?;
    let bundle = parse_recorded(documents.iter().map(Vec::as_slice))?;
    bundle.project_recorded(
        at,
        &mut Positions::default(),
        sources,
        &bundle.read_tls_fields()?,
    )
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn decode_recorded_files(buffers: &[Vec<u8>], lengths: Vec<usize>) -> Option<Vec<Vec<Value>>> {
    buffers
        .iter()
        .zip(lengths)
        .map(|(buffer, len)| document::decode(std::str::from_utf8(buffer.get(..len)?).ok()?))
        .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn parse_recorded<'a>(documents: impl Iterator<Item = &'a [Value]>) -> Option<Bundle<'a>> {
    let mut bundle = Vec::new();
    for (position, file) in documents.enumerate() {
        let slot = u8::try_from(position).ok()?;
        bundle.extend(cleartext_objects(file)?.iter().map(|object| (slot, object)));
        if bundle.len() > MAX_OBJECTS {
            return None;
        }
    }
    let bundle = parse_objects(bundle.into_iter(), true)?;
    if bundle.secrets.is_empty() && bundle.workloads.is_empty() {
        return None;
    }
    Some(bundle)
}

fn label(text: &str) -> bool {
    let bytes = text.as_bytes();
    let alphanumeric = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    bytes.len() <= 63
        && bytes.first().is_some_and(alphanumeric)
        && bytes.last().is_some_and(alphanumeric)
        && bytes.iter().all(|b| alphanumeric(b) || *b == b'-')
}

fn name(value: &Value) -> Option<&str> {
    let text = value.text()?;
    (text.len() <= 253 && text.split('.').all(label)).then_some(text)
}

fn data_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 253
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn metadata(object: &Value) -> Option<(&str, &str)> {
    let meta = object.get("metadata")?;
    let name = name(meta.get("name")?)?;
    let namespace = match meta.get("namespace") {
        Some(namespace) => namespace.text().filter(|value| label(value))?,
        None => "default",
    };
    Some((namespace, name))
}

fn list<'a>(object: &'a Value, key: &str) -> Option<&'a [Value]> {
    object.map()?;
    match object.get(key) {
        Some(value) => value.list(),
        None => Some(&[]),
    }
}

struct Secret<'a> {
    namespace: &'a str,
    name: &'a str,
    keys: BTreeSet<&'a str>,
    values: CredentialValueKinds,
    file: u8,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    object: &'a Value,
}

fn secret(object: &Value, file: u8) -> Option<Secret<'_>> {
    let (namespace, name) = metadata(object)?;
    let mut keys = BTreeSet::new();
    let mut values = CredentialValueKinds::default();
    for field in ["data", "stringData"] {
        if let Some(value) = object.get(field) {
            for (key, value) in value.map()? {
                if !data_key(key) {
                    return None;
                }
                let kind = if value.text()?.is_empty() {
                    CredentialValueKind::Empty
                } else {
                    CredentialValueKind::Literal
                };
                values |= kind.into();
                keys.insert(key.as_str());
            }
        }
    }
    Some(Secret {
        namespace,
        name,
        keys,
        values,
        file,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        object,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
enum TlsField {
    Missing,
    Unavailable,
    Observed(Vec<PemCertificate>),
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TlsField {
    fn project(&self) -> TlsEvidence {
        match self {
            Self::Missing => TlsEvidence::Missing {},
            Self::Unavailable => TlsEvidence::Unavailable {},
            Self::Observed(entries) => TlsEvidence::Observed {
                certificates: entries.iter().map(PemCertificate::validity).collect(),
            },
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn tls_field(secret: &Value) -> Option<TlsField> {
    if secret.get("type")?.text()? != "kubernetes.io/tls" {
        return None;
    }
    let certificate = |field| secret.get(field)?.get("tls.crt")?.text();
    // The literal declaration takes precedence for this field, even when empty.
    let certificates = if let Some(pem) = certificate("stringData") {
        decode_certificate_pem(pem.as_bytes())
    } else if let Some(encoded) = certificate("data") {
        let decode = || {
            let encoding = data_encoding::BASE64;
            let mut decoded = Zeroizing::new(vec![0; encoding.decode_len(encoded.len()).ok()?]);
            let size = encoding.decode_mut(encoded.as_bytes(), &mut decoded).ok()?;
            decode_certificate_pem(decoded.get(..size)?)
        };
        decode()
    } else {
        return Some(TlsField::Missing);
    };
    Some(certificates.map_or(TlsField::Unavailable, TlsField::Observed))
}

struct Selector<'a> {
    name: &'a str,
    key: Option<&'a str>,
    location: Location,
    optional: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WorkloadName<'a> {
    namespace: &'a str,
    api: &'a str,
    kind: &'a str,
    name: &'a str,
}

struct Workload<'a> {
    identity: WorkloadName<'a>,
    kind: WorkloadKind,
    selectors: Vec<Selector<'a>>,
    file: u8,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pod: Option<&'a Value>,
}

fn optional_flag(object: &Value) -> Option<bool> {
    match object.get("optional") {
        Some(value) => value.boolean(),
        None => Some(false),
    }
}

fn pod_spec<'a>(object: &'a Value, api: &str, kind: &str) -> Option<Option<&'a Value>> {
    let pod = match (api, kind) {
        ("v1", "Pod") => object.get("spec")?,
        ("apps/v1", "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet")
        | ("batch/v1", "Job") => object.get("spec")?.get("template")?.get("spec")?,
        ("batch/v1", "CronJob") => object
            .get("spec")?
            .get("jobTemplate")?
            .get("spec")?
            .get("template")?
            .get("spec")?,
        _ => return Some(None),
    };
    pod.map()?;
    Some(Some(pod))
}

fn container_refs<'a>(
    container: &'a Value,
    selectors: &mut Vec<Selector<'a>>,
    mounts: &mut volume_mounts::Mounts<'a>,
) -> Option<()> {
    let mut env_names = BTreeSet::new();
    for env in list(container, "env")? {
        let env_name = env.get("name")?.text().filter(|name| !name.is_empty())?;
        if !env_names.insert(env_name) {
            return None;
        }
        let Some(source) = env.get("valueFrom") else {
            continue;
        };
        let fields = source.map()?;
        if let Some(selector) = source.get("secretKeyRef") {
            if fields.len() != 1
                || env
                    .get("value")
                    .is_some_and(|value| value.text() != Some(""))
            {
                return None;
            }
            selectors.push(Selector {
                name: name(selector.get("name")?)?,
                key: Some(selector.get("key")?.text().filter(|key| data_key(key))?),
                location: Location::EnvironmentKey,
                optional: optional_flag(selector)?,
            });
        }
    }
    for source in list(container, "envFrom")? {
        source.map()?;
        if let Some(selector) = source.get("secretRef") {
            if source.get("configMapRef").is_some() {
                return None;
            }
            selectors.push(Selector {
                name: name(selector.get("name")?)?,
                key: None,
                location: Location::EnvironmentSource,
                optional: optional_flag(selector)?,
            });
        }
    }
    volume_mounts::collect(container, mounts)
}

fn workload<'a>(
    identity: WorkloadName<'a>,
    pod: &'a Value,
    file: u8,
    secrets: &volume_mounts::KnownSecrets<'_, 'a>,
) -> Option<Workload<'a>> {
    let mut selectors = Vec::new();
    let mut mounts = volume_mounts::Mounts::new();
    let mut containers = BTreeSet::new();
    if list(pod, "containers")?.is_empty() {
        return None;
    }
    for field in ["initContainers", "containers", "ephemeralContainers"] {
        for container in list(pod, field)? {
            if !containers.insert(name(container.get("name")?)?) {
                return None;
            }
            container_refs(container, &mut selectors, &mut mounts)?;
        }
    }
    volume_mounts::append(pod, mounts, identity.namespace, secrets, &mut selectors)?;
    for secret in image_pull_names(pod)? {
        selectors.push(Selector {
            name: secret,
            key: None,
            location: Location::ImagePull,
            optional: false,
        });
    }
    Some(Workload {
        identity,
        kind: WorkloadKind::PodSpec,
        selectors,
        file,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        pod: Some(pod),
    })
}

fn ingress<'a>(identity: WorkloadName<'a>, spec: &'a Value, file: u8) -> Option<Workload<'a>> {
    let mut selectors = Vec::new();
    for entry in list(spec, "tls")? {
        if entry
            .map()?
            .keys()
            .any(|key| !matches!(key.as_str(), "hosts" | "secretName"))
            || list(entry, "hosts")?
                .iter()
                .any(|host| host.text().is_none())
        {
            return None;
        }
        let Some(secret) = entry.get("secretName") else {
            continue;
        };
        if secret.text()?.is_empty() {
            continue;
        }
        selectors.push(Selector {
            name: name(secret)?,
            key: None,
            location: Location::IngressTls,
            optional: false,
        });
    }
    Some(Workload {
        identity,
        kind: WorkloadKind::Ingress,
        selectors,
        file,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        pod: None,
    })
}

fn image_pull_names(object: &Value) -> Option<Vec<&str>> {
    let list = match object.get("imagePullSecrets") {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(entries) => entries.list()?,
    };
    list.iter()
        .map(|reference| name(reference.get("name")?))
        .collect()
}

struct Bundle<'a> {
    secrets: Vec<Secret<'a>>,
    workloads: Vec<Workload<'a>>,
    skipped: usize,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    service_accounts: BTreeMap<(&'a str, &'a str), service_accounts::Account<'a>>,
}

fn objects(documents: &[Value]) -> Option<&[Value]> {
    let objects = match documents {
        [root] if root.get("kind").and_then(Value::text) == Some("List") => {
            if root.get("apiVersion")?.text()? != "v1" {
                return None;
            }
            root.get("items")?.list()?
        }
        _ => documents,
    };
    (1..=MAX_OBJECTS)
        .contains(&objects.len())
        .then_some(objects)
}

fn parse(documents: &[Value]) -> Option<Bundle<'_>> {
    parse_objects(objects(documents)?.iter().map(|object| (0, object)), false)
}

fn cleartext_objects(documents: &[Value]) -> Option<&[Value]> {
    let objects = objects(documents)?;
    // Keep encrypted manifest payloads in the SOPS detector's scope.
    (!documents
        .iter()
        .chain(objects)
        .any(|object| object.get("sops").is_some()))
    .then_some(objects)
}

fn parse_objects<'a>(
    objects: impl ExactSizeIterator<Item = (u8, &'a Value)>,
    _recorded: bool,
) -> Option<Bundle<'a>> {
    if !(1..=MAX_OBJECTS).contains(&objects.len()) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut secrets = Vec::new();
    let mut workload_specs = Vec::new();
    let mut skipped = 0;
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    let mut service_accounts = BTreeMap::new();
    for (file, object) in objects {
        let api = object.get("apiVersion")?.text()?;
        let kind = object.get("kind")?.text()?;
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if _recorded && (api, kind) == ("v1", "ServiceAccount") {
            let identity = metadata(object)?;
            let account = service_accounts::Account {
                file,
                secrets: image_pull_names(object)?,
            };
            if service_accounts.insert(identity, account).is_some() {
                return None;
            }
            // Accounts become attributed objects when an inheritance is projected.
            skipped += 1;
            continue;
        }
        if (api, kind) == ("v1", "Secret") {
            let secret = secret(object, file)?;
            if !seen.insert((api, kind, secret.namespace, secret.name)) {
                return None;
            }
            secrets.push(secret);
            continue;
        }
        let is_ingress = (api, kind) == ("networking.k8s.io/v1", "Ingress");
        let spec = if is_ingress {
            Some(object.get("spec")?)
        } else {
            pod_spec(object, api, kind)?
        };
        if let Some(spec) = spec {
            let (namespace, name) = metadata(object)?;
            if !seen.insert((api, kind, namespace, name)) {
                return None;
            }
            let identity = WorkloadName {
                namespace,
                api,
                kind,
                name,
            };
            workload_specs.push((identity, spec, file, is_ingress));
        } else if kind == "List" || api.is_empty() || kind.is_empty() {
            return None;
        } else {
            skipped += 1;
        }
    }
    let bindings = secrets
        .iter()
        .map(|secret| secret.keys.len() + 1)
        .sum::<usize>();
    let known = secrets
        .iter()
        .map(|secret| ((secret.namespace, secret.name), &secret.keys))
        .collect::<BTreeMap<_, _>>();
    let workloads = workload_specs
        .into_iter()
        .map(|(identity, spec, file, is_ingress)| {
            if is_ingress {
                ingress(identity, spec, file)
            } else {
                workload(identity, spec, file, &known)
            }
        })
        .collect::<Option<Vec<_>>>()?;
    let requests = workloads
        .iter()
        .map(|workload| workload.selectors.len())
        .sum::<usize>();
    (bindings <= MAX_RECORDS && requests <= MAX_RECORDS).then_some(Bundle {
        secrets,
        workloads,
        skipped,
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        service_accounts,
    })
}

pub(crate) fn manifest_hints(text: &str) -> Option<CredentialValueKinds> {
    // Escaped JSON or YAML keys are still checked by the full document parser.
    let possible_manifest =
        text.contains('\\') || (text.contains("apiVersion") && text.contains("kind"));
    if !possible_manifest || !text.contains(':') {
        return None;
    }
    let documents = document::decode(text)?;
    let objects = cleartext_objects(&documents)?;
    let bundle = parse_objects(objects.iter().map(|object| (0, object)), false)?;
    let mut accounts = BTreeSet::new();
    let mut account_references = false;
    for object in objects.iter().filter(|object| {
        object.get("apiVersion").and_then(Value::text) == Some("v1")
            && object.get("kind").and_then(Value::text) == Some("ServiceAccount")
    }) {
        if !accounts.insert(metadata(object)?) {
            return None;
        }
        account_references |= !image_pull_names(object)?.is_empty();
    }
    if bundle.secrets.is_empty() && bundle.workloads.is_empty() && accounts.is_empty() {
        return None;
    }
    let mut values = CredentialValueKinds::default();
    for secret in &bundle.secrets {
        values |= secret.values;
    }
    if account_references
        || bundle
            .workloads
            .iter()
            .any(|workload| !workload.selectors.is_empty())
    {
        values |= CredentialValueKind::Reference.into();
    }
    Some(values)
}

#[derive(Default)]
struct Positions<'a> {
    scopes: BTreeMap<&'a str, Id>,
    names: BTreeMap<Id, BTreeMap<&'a str, Id>>,
    keys: BTreeMap<(Id, Id), BTreeMap<&'a str, Id>>,
}

impl<'a> Bundle<'a> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn read_tls_fields(&self) -> Option<BTreeMap<Id, TlsField>> {
        let mut fields = BTreeMap::new();
        for (index, secret) in self.secrets.iter().enumerate() {
            if let Some(field) = tls_field(secret.object) {
                fields.insert(Id::new((index + 1).try_into().ok()?)?, field);
            }
        }
        Some(fields)
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn project_recorded(
        &self,
        at: &str,
        positions: &mut Positions<'a>,
        sources: RecordedFormatSources,
        fields: &BTreeMap<Id, TlsField>,
    ) -> Option<Snapshot> {
        let object_sources = ObjectSources {
            secrets: self.secrets.iter().map(|secret| secret.file).collect(),
            workloads: self
                .workloads
                .iter()
                .map(|workload| workload.file)
                .collect(),
        };
        let snapshot = self.project(at, positions)?;
        let certificates = fields
            .iter()
            .map(|(&secret, field)| {
                let certificate_key = match field {
                    TlsField::Missing => None,
                    _ => {
                        let source = snapshot.secrets().get(usize::from(secret.get()) - 1)?;
                        Some(
                            *positions
                                .keys
                                .get(&(source.scope, source.name))?
                                .get("tls.crt")?,
                        )
                    }
                };
                Some(TlsCertificates {
                    secret,
                    certificate_key,
                    evidence: field.project(),
                })
            })
            .collect::<Option<_>>()?;
        let snapshot = snapshot
            .with_recorded_sources(sources)?
            .with_object_sources(object_sources)?
            .with_tls_certificates(certificates)?
            .with_registry_credentials(registry::credentials(&self.secrets)?)?;
        match service_accounts::project(self, positions)? {
            Some(pulls) => snapshot.with_service_account_pulls(pulls),
            None => Some(snapshot),
        }
    }

    fn project(&self, at: &str, positions: &mut Positions<'a>) -> Option<Snapshot> {
        let mut bindings = Vec::new();
        for secret in &self.secrets {
            let scope = ordinal(&mut positions.scopes, secret.namespace)?;
            let name = ordinal(positions.names.entry(scope).or_default(), secret.name)?;
            let keys = positions.keys.entry((scope, name)).or_default();
            for key in &secret.keys {
                ordinal(keys, key)?;
            }
            bindings.push(kubernetes::Secret {
                scope,
                name,
                keys: u16::try_from(keys.len()).ok()?,
            });
        }

        let mut consumers = Vec::new();
        for workload in &self.workloads {
            let scope = ordinal(&mut positions.scopes, workload.identity.namespace)?;
            let namespace = positions.names.entry(scope).or_default();
            let mut selectors = Vec::new();
            for selector in &workload.selectors {
                let secret = ordinal(namespace, selector.name)?;
                let key = match selector.key {
                    Some(key) => {
                        ordinal(positions.keys.entry((scope, secret)).or_default(), key)?.get()
                    }
                    None => 0,
                };
                selectors.push(kubernetes::Selector {
                    secret,
                    key,
                    location: selector.location,
                    optional: selector.optional,
                });
            }
            consumers.push(kubernetes::Workload {
                scope,
                kind: workload.kind,
                selectors,
            });
        }
        Snapshot::new(at, self.skipped, bindings, consumers)
    }
}

fn ordinal<'a>(positions: &mut BTreeMap<&'a str, Id>, value: &'a str) -> Option<Id> {
    let next = Id::new(u16::try_from(positions.len() + 1).ok()?)?;
    Some(*positions.entry(value).or_insert(next))
}
