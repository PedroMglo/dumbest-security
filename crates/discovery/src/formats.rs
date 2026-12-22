//! Redacted format and field observations in sealed synthetic workers.
#![forbid(unsafe_code)]
use crate::config_value;
use data_encoding::Encoding;
use ds_domain::formats::{
    sops_providers::{Provider as SopsProvider, Providers as SopsProviders},
    CredentialPatterns, CredentialValueKind, CredentialValueKinds, FormatSnapshot,
    FormatTreeCoverage,
};
use ds_isolation::{MemoryGuard, PipeGuard};
use ds_pki::ssh::{
    recognize_private_key_envelope, recognize_text_certificates, recognize_text_keys, InputKind,
    PRIVATE_KEY_PEM_BEGIN,
};
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Serialize;
use std::{cell::Cell, fmt};
use zeroize::Zeroizing;

mod age;
mod ansible_vault;
mod ansible_vault_config;
mod apache_auth;
mod apache_tls;
mod aws_profile;
mod batch;
mod cargo_registry;
mod compose;
mod credential_patterns;
mod dockerfile;
mod git_credentials;
mod gnupg;
mod google_credentials;
mod google_external_account;
mod gradle;
mod ini;
mod java_properties;
mod java_tls;
mod kubeconfig;
mod maven;
mod networkmanager;
mod nginx_tls;
pub(crate) mod npm_auth;
mod openpgp;
mod openvpn;
mod password_files;
mod postgres_service;
mod postgres_tls;
mod python_registry;
mod registry_auth;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod selected_file_lineage;
mod sops;
mod ssh_config;
mod structured;
mod systemd;
mod terraform_state;
mod uri;
mod wireguard;
mod xml_config;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use ansible_vault_config::{
    project_ansible_vault_lineage, project_recorded_ansible_vault_lineage,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use apache_auth::{project_apache_auth_lineage, project_recorded_apache_auth_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use apache_tls::{project_apache_tls_lineage, project_recorded_apache_tls_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use aws_profile::{project_aws_profile_lineage, project_recorded_aws_profile_lineage};
pub use batch::project_synthetic_batch_pipe;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use batch::{
    project_synthetic_batch_files, project_synthetic_batch_files_with_registry,
    project_synthetic_file_comparison,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use cargo_registry::{project_cargo_registry_lineage, project_recorded_cargo_registry_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use compose::{
    project_compose_capture, project_compose_lineage, project_compose_with_builds,
    project_compose_with_mounts, project_compose_with_options, project_recorded_compose_capture,
    ComposeBuildCapture, ComposeOptions,
};
pub use ds_domain::formats::{Format, RULE_VERSION};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use git_credentials::{
    project_git_credential_lineage, project_recorded_git_credential_lineage,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use gnupg::{project_gnupg_lineage, project_recorded_gnupg_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use google_external_account::{
    project_google_external_account_lineage, project_recorded_google_external_account_lineage,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use gradle::{project_gradle_lineage, project_recorded_gradle_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use java_properties::credential_literal as java_property_literal;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) use java_tls::is_store_password as is_java_store_password;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use java_tls::{project_java_tls_lineage, project_recorded_java_tls_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use kubeconfig::{project_kubeconfig_lineage, project_recorded_kubeconfig_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use maven::{project_maven_lineage, project_recorded_maven_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use networkmanager::{project_networkmanager_lineage, project_recorded_networkmanager_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use nginx_tls::{
    project_nginx_tls_lineage, project_recorded_nginx_tls_lineage,
    project_recorded_nginx_tls_with_prefixes,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use npm_auth::{project_npm_registry_lineage, project_recorded_npm_registry_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use openvpn::{project_openvpn_lineage, project_recorded_openvpn_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use postgres_service::{
    project_postgres_service_lineage, project_recorded_postgres_service_lineage,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use postgres_tls::{project_postgres_tls_lineage, project_recorded_postgres_tls_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use python_registry::{project_pip_tls_lineage, project_recorded_pip_tls_lineage};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use ssh_config::{
    project_recorded_ssh_config_lineage, project_recorded_ssh_config_with_prefixes,
    project_ssh_config_lineage,
};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub use systemd::{project_recorded_systemd_lineage, project_systemd_lineage};

pub const MAX_INPUT: usize = ds_domain::formats::MAX_FORMAT_INPUT_BYTES;
const MAX_DOCUMENT_DEPTH: u8 = 16;
const MAX_MAP_ENTRIES: usize = 128;
const MAX_KEY_BYTES: usize = 256;
const MAX_ARRAY_ENTRIES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DocumentError {
    Invalid,
    Limit,
}

/// Only fixed labels leave the parser. A literal can be a placeholder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hint {
    pub format: Format,
    pub potential_credential_field: bool,
    #[serde(serialize_with = "serialize_kinds")]
    pub credential_value_kinds: CredentialValueKinds,
    #[serde(
        skip_serializing_if = "CredentialPatterns::is_empty",
        serialize_with = "serialize_patterns"
    )]
    pub credential_patterns: CredentialPatterns,
    #[serde(
        skip_serializing_if = "SopsProviders::is_empty",
        serialize_with = "serialize_sops_providers"
    )]
    pub sops_providers: SopsProviders,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_auth: Option<ds_domain::formats::registry_auth::RegistryAuthDetails>,
}

fn serialize_kinds<S: serde::Serializer>(
    kinds: &CredentialValueKinds,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(kinds.iter())
}

fn serialize_patterns<S: serde::Serializer>(
    patterns: &CredentialPatterns,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(patterns.iter())
}

fn serialize_sops_providers<S: serde::Serializer>(
    providers: &SopsProviders,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(providers.iter().map(SopsProvider::label))
}

pub(crate) fn decode_credential_bytes(
    encoding: &Encoding,
    text: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0; encoding.decode_len(text.len()).ok()?]);
    let used = encoding.decode_mut(text.as_bytes(), &mut bytes).ok()?;
    bytes.truncate(used);
    Some(bytes)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn registry_secret_fields(
    bytes: &[u8],
    kind: ds_domain::kubernetes::RegistrySecretKind,
) -> Option<(u16, CredentialValueKinds)> {
    if bytes.len() > MAX_INPUT {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?.trim();
    if !text.starts_with('{') {
        return None;
    }
    let mut json = serde_json::Deserializer::from_str(text);
    deserialize_document(Labels::ROOT, &mut json).ok()?;
    json.end().ok()?;
    registry_auth::pull_entries(text, kind)
}

impl Hint {
    pub fn to_snapshot(self, observed_at: &str) -> Option<FormatSnapshot> {
        snapshot_from_hints(observed_at, [self], None, Vec::new())
    }

    fn new(format: Format, credential_value_kinds: CredentialValueKinds) -> Self {
        Self {
            format,
            potential_credential_field: !credential_value_kinds.is_empty(),
            credential_value_kinds,
            credential_patterns: CredentialPatterns::default(),
            sops_providers: SopsProviders::default(),
            registry_auth: None,
        }
    }

    fn document(format: Format, result: Result<CredentialValueKinds, DocumentError>) -> Self {
        match result {
            Ok(kinds) => Self::new(format, kinds),
            Err(error) => Self::new(
                match error {
                    DocumentError::Invalid => Format::Malformed,
                    DocumentError::Limit => Format::DocumentLimit,
                },
                CredentialValueKinds::default(),
            ),
        }
    }
}

fn snapshot_from_hints(
    at: &str,
    hints: impl IntoIterator<Item = Hint>,
    coverage: Option<FormatTreeCoverage>,
    prefixes: Vec<usize>,
) -> Option<FormatSnapshot> {
    let mut samples = Vec::new();
    let mut patterns = Vec::new();
    let mut providers = Vec::new();
    let mut registry_auth = None;
    for hint in hints {
        if samples.is_empty() {
            registry_auth = hint.registry_auth;
        }
        samples.push((hint.format, hint.credential_value_kinds));
        patterns.push(hint.credential_patterns);
        providers.push(hint.sops_providers);
    }
    let whole_file = samples.len() == 1 && coverage.is_none() && prefixes.is_empty();
    let snapshot = FormatSnapshot::with_prefix_samples(at, samples, coverage, prefixes)?
        .with_credential_patterns(patterns)?
        .with_sops_providers(providers)?;
    match registry_auth.filter(|_| whole_file) {
        Some(details) => snapshot.with_registry_auth(details),
        None => Some(snapshot),
    }
}

fn field(key: &str) -> bool {
    if key.len() > 128 {
        return false;
    }
    let segments = key.split(['_', '-', '.']);
    if !segments
        .clone()
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric()))
    {
        return false;
    }
    let mut segments = segments.rev();
    let last = segments.next().unwrap_or_default();
    const WORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "token",
        "secret",
        "apikey",
        "accesstoken",
        "refreshtoken",
        "clientsecret",
        "privatekey",
        "presharedkey",
    ];
    const KEY_TYPES: &[&str] = &[
        "api",
        "private",
        "preshared",
        "signing",
        "encryption",
        "secret",
    ];
    WORDS.iter().any(|label| last.eq_ignore_ascii_case(label))
        || (last.eq_ignore_ascii_case("key")
            && segments.next().is_some_and(|kind| {
                KEY_TYPES
                    .iter()
                    .any(|label| kind.eq_ignore_ascii_case(label))
                    || (kind.eq_ignore_ascii_case("access")
                        && segments
                            .next()
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("secret")))
            }))
}

#[derive(Clone, Copy)]
enum Position {
    Ordinary,
    Manifest,
    ApiVersion,
    Kind,
    Data,
    DataValue,
    ComposeServices,
    ComposeService,
    ComposeImage,
    ComposeBuild,
    ComposeVariables,
    ComposeVariable,
    ComposeAssignment,
    ComposeSecrets,
    ComposeSecret,
    ComposeSecretSource,
    Kubeconfig(kubeconfig::Position),
    CargoRegistry(cargo_registry::Position),
}

#[derive(Default)]
struct Findings {
    named: CredentialValueKinds,
    data: CredentialValueKinds,
    v1: bool,
    secret: bool,
    registry_candidate: bool,
    dockercfg_candidate: bool,
    google_credentials_candidate: bool,
    terraform_state_candidate: bool,
    compose: bool,
    compose_fields: CredentialValueKinds,
    kubeconfig: kubeconfig::Findings,
    cargo_registry: cargo_registry::Findings,
    sops: sops::Evidence,
}

impl Findings {
    fn merge(&mut self, other: Self) {
        self.named |= other.named;
        self.data |= other.data;
        self.v1 |= other.v1;
        self.secret |= other.secret;
        self.dockercfg_candidate |= other.dockercfg_candidate;
        self.compose |= other.compose;
        self.compose_fields |= other.compose_fields;
        self.kubeconfig.merge(other.kubeconfig);
        self.cargo_registry.merge(other.cargo_registry);
        self.sops.merge(other.sops);
    }

    fn kinds(self) -> CredentialValueKinds {
        if self.compose {
            return self.compose_fields;
        }
        let mut kinds = self.named;
        if self.v1 && self.secret {
            kinds |= self.data;
        }
        kinds
    }
}

// Keep active map keys for duplicate detection and discard scalar values
// immediately after their shape check.
#[derive(Clone, Copy)]
struct Labels {
    depth: u8,
    position: Position,
    credential_field: bool,
    sops_position: Option<sops::Position>,
}

impl Labels {
    const ROOT: Self = Self {
        depth: 0,
        position: Position::Ordinary,
        credential_field: false,
        sops_position: None,
    };

    const MANIFEST: Self = Self {
        position: Position::Manifest,
        ..Self::ROOT
    };

    const TOML: Self = Self {
        position: Position::CargoRegistry(cargo_registry::Position::Root),
        ..Self::ROOT
    };

    fn manifest(text: &str) -> Self {
        Self {
            sops_position: sops::Position::root(text),
            ..Self::MANIFEST
        }
    }

    fn map_value(self, key: &str) -> Self {
        let position = match self.position {
            Position::Manifest => match key {
                "apiVersion" => Position::ApiVersion,
                "kind" => Position::Kind,
                "data" | "stringData" => Position::Data,
                "services" => Position::ComposeServices,
                _ => kubeconfig::collection(key).map_or(Position::Ordinary, Position::Kubeconfig),
            },
            Position::Data
                if !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) =>
            {
                Position::DataValue
            }
            Position::ComposeServices if compose::resource_name(key) => Position::ComposeService,
            Position::ComposeService => match key {
                "image" => Position::ComposeImage,
                "build" => Position::ComposeBuild,
                "environment" => Position::ComposeVariables,
                "secrets" => Position::ComposeSecrets,
                _ => Position::Ordinary,
            },
            Position::ComposeBuild => match key {
                "args" => Position::ComposeVariables,
                "secrets" => Position::ComposeSecrets,
                _ => Position::Ordinary,
            },
            Position::ComposeVariables if config_value::is_name(key) => Position::ComposeVariable,
            Position::ComposeSecret if key == "source" => Position::ComposeSecretSource,
            Position::Kubeconfig(position) => position
                .map_value(key)
                .map_or(Position::Ordinary, Position::Kubeconfig),
            Position::CargoRegistry(position) => Position::CargoRegistry(position.map_value(key)),
            _ => Position::Ordinary,
        };
        Self {
            depth: self.depth + 1,
            position,
            credential_field: field(key),
            sops_position: self.sops_position.map(|position| position.map_value(key)),
        }
    }

    fn sequence_value(self) -> Self {
        Self {
            depth: self.depth + 1,
            position: match self.position {
                Position::ComposeVariables => Position::ComposeAssignment,
                Position::ComposeSecrets => Position::ComposeSecret,
                Position::Kubeconfig(position) => position
                    .sequence_value()
                    .map_or(Position::Ordinary, Position::Kubeconfig),
                _ => Position::Ordinary,
            },
            sops_position: self.sops_position.map(sops::Position::sequence_value),
            ..Self::ROOT
        }
    }

    fn named(self, kind: CredentialValueKind) -> Findings {
        let mut findings = Findings::default();
        if self.credential_field {
            findings.named = kind.into();
            if matches!(self.sops_position, Some(sops::Position::Value { .. })) {
                findings.sops.cleartext_kinds = kind.into();
            }
            if matches!(
                self.position,
                Position::Ordinary | Position::ComposeVariable | Position::Kubeconfig(_)
            ) {
                findings.compose_fields = kind.into();
            }
        }
        findings
    }

    fn hint(self, kind: CredentialValueKind) -> Findings {
        let mut findings = self.named(kind);
        if let Position::Kubeconfig(position) = self.position {
            findings.kubeconfig = position.scalar(kind);
        }
        if matches!(self.position, Position::CargoRegistry(_)) {
            findings.cargo_registry = cargo_registry::Findings::unexpected();
        }
        findings
    }

    fn mapping(self) -> Findings {
        let mut findings = self.named(CredentialValueKind::Unclassified);
        findings.compose = matches!(self.position, Position::ComposeBuild);
        if let Position::CargoRegistry(position) = self.position {
            findings.cargo_registry = position.mapping();
        }
        findings
    }

    fn finish_mapping(self, mut findings: Findings) -> Findings {
        if let Position::Kubeconfig(position) = self.position {
            findings.kubeconfig = position.finish_mapping(findings.kubeconfig);
        }
        if let Some(position) = self.sops_position {
            findings.sops.finish_mapping(position);
        }
        findings
    }

    fn sequence(self) -> Findings {
        let mut findings = self.named(CredentialValueKind::Unclassified);
        match self.position {
            Position::Kubeconfig(position) => findings.kubeconfig = position.sequence(),
            Position::CargoRegistry(_) => {
                findings.cargo_registry = cargo_registry::Findings::unexpected()
            }
            _ => {}
        }
        findings
    }

    fn null(self) -> Findings {
        let mut findings = self.hint(CredentialValueKind::Empty);
        if self.credential_field && matches!(self.position, Position::ComposeVariable) {
            findings.compose_fields = CredentialValueKind::Reference.into();
        }
        findings
    }

    fn observe_scalar(self) -> bool {
        self.credential_field
            || self
                .sops_position
                .is_some_and(sops::Position::observes_text)
            || matches!(
                self.position,
                Position::ApiVersion
                    | Position::Kind
                    | Position::DataValue
                    | Position::ComposeImage
                    | Position::ComposeBuild
                    | Position::ComposeAssignment
                    | Position::ComposeSecret
                    | Position::ComposeSecretSource
                    | Position::Kubeconfig(_)
            )
    }

    fn text(self, value: &str, classify: impl FnOnce() -> CredentialValueKind) -> Findings {
        let mut findings = Findings::default();
        if self.credential_field || matches!(self.position, Position::DataValue) {
            let kind = classify();
            findings = self.named(kind);
            if matches!(self.position, Position::DataValue) {
                findings.data = kind.into();
            }
        }
        findings.v1 = matches!(self.position, Position::ApiVersion) && value == "v1";
        findings.secret = matches!(self.position, Position::Kind) && value == "Secret";
        findings.kubeconfig.config_kind =
            matches!(self.position, Position::Kind) && value == "Config";
        match self.position {
            Position::Kubeconfig(position) => findings.kubeconfig = position.text(value),
            Position::CargoRegistry(position) => findings.cargo_registry = position.text(value),
            Position::ComposeImage | Position::ComposeBuild => {
                findings.compose = !value.trim().is_empty();
            }
            Position::ComposeVariable if self.credential_field => {
                findings.compose_fields = compose::variable(value).into();
            }
            Position::ComposeAssignment => {
                findings.compose_fields =
                    compose::assignment(value).map_or_else(Default::default, Into::into);
            }
            Position::ComposeSecret | Position::ComposeSecretSource
                if compose::resource_name(value) =>
            {
                findings.compose_fields = CredentialValueKind::Reference.into();
            }
            _ => {}
        }
        if let Some(position) = self.sops_position {
            findings.sops.text(position, value);
        }
        findings
    }
}

#[derive(Clone, Copy)]
struct DocumentLabels<'a> {
    labels: Labels,
    collection_limit: Option<usize>,
    // Keep the worker's budget decision independent of parser error text.
    limited: &'a Cell<bool>,
}

impl DocumentLabels<'_> {
    fn limit<E: serde::de::Error>(self) -> E {
        self.limited.set(true);
        E::custom("document limit")
    }
}

fn deserialize_document<'de, D: Deserializer<'de>>(
    labels: Labels,
    deserializer: D,
) -> Result<Findings, DocumentError> {
    deserialize_document_with_collections(labels, deserializer, None)
}

fn deserialize_document_with_collections<'de, D: Deserializer<'de>>(
    labels: Labels,
    deserializer: D,
    collection_limit: Option<usize>,
) -> Result<Findings, DocumentError> {
    let limited = Cell::new(false);
    DocumentLabels {
        labels,
        collection_limit,
        limited: &limited,
    }
    .deserialize(deserializer)
    .map_err(|_| {
        if limited.get() {
            DocumentError::Limit
        } else {
            DocumentError::Invalid
        }
    })
}

impl<'de> DeserializeSeed<'de> for DocumentLabels<'_> {
    type Value = Findings;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Findings, D::Error> {
        if self.labels.depth > MAX_DOCUMENT_DEPTH {
            return Err(self.limit());
        }
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for DocumentLabels<'_> {
    type Value = Findings;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("bounded configuration")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut keys = std::collections::BTreeSet::new();
        let mut findings = self.labels.mapping();
        while let Some(key) = map.next_key::<String>()? {
            if keys.len() >= self.collection_limit.unwrap_or(MAX_MAP_ENTRIES)
                || key.len() > MAX_KEY_BYTES
            {
                return Err(self.limit());
            }
            let labels = self.labels.map_value(&key);
            if self.labels.depth == 0 {
                findings.registry_candidate |= registry_auth::candidate_key(&key);
                findings.google_credentials_candidate |= key == "type";
                findings.terraform_state_candidate |= key == "terraform_version";
            }
            if self.labels.depth == 1 && key == "auth" {
                findings.dockercfg_candidate = true;
            }
            if !keys.insert(key) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            findings.merge(map.next_value_seed(Self { labels, ..self })?);
        }
        Ok(self.labels.finish_mapping(findings))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut findings = self.labels.sequence();
        let child = Self {
            labels: self.labels.sequence_value(),
            ..self
        };
        let mut n = 0;
        while let Some(item) = seq.next_element_seed(child)? {
            n += 1;
            if n > self.collection_limit.unwrap_or(MAX_ARRAY_ENTRIES) {
                return Err(self.limit());
            }
            findings.merge(item);
        }
        Ok(findings)
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(self.labels.hint(CredentialValueKind::Unclassified))
    }
    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(self.labels.text(value, || config_value::text(value)))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(self.labels.null())
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(self.labels.hint(CredentialValueKind::Unclassified))
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(self.labels.hint(CredentialValueKind::Unclassified))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(self.labels.hint(CredentialValueKind::Unclassified))
    }
}

pub fn classify(_guard: &MemoryGuard, input: &[u8]) -> Hint {
    detect(input)
}

pub fn classify_synthetic_pipe(guard: PipeGuard<'_>) -> Option<Hint> {
    let mut buffer = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let count = guard.read_into(&mut buffer)?;
    (count <= MAX_INPUT).then(|| detect(&buffer[..count]))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn classify_synthetic_file(guard: ds_isolation::LocalFileGuard<'_>) -> Option<Hint> {
    let mut buffer = Zeroizing::new(vec![0; MAX_INPUT + 1]);
    let count = guard.read_into(&mut buffer)?;
    Some(detect(&buffer[..count]))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn classify_verified_format(
    guard: ds_isolation::VersionedLocalFileGuard<'_>,
    observed_at: &str,
) -> Option<ds_domain::formats::FormatSnapshot> {
    let mut buffer = Zeroizing::new([0; MAX_INPUT + 1]);
    let len = guard.read_into(buffer.as_mut())?;
    verified_sample(&buffer[..len], observed_at, false)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn classify_verified_formats(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed_at: &str,
) -> Option<Vec<ds_domain::formats::FormatSnapshot>> {
    let mut buffers = sample_buffers(guard.sample_buffer_sizes(), |_| MAX_INPUT + 1)?;
    let samples = guard.read_samples_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    buffers
        .iter()
        .zip(samples)
        .map(|(bytes, (size, prefix_only))| {
            verified_sample(&bytes[..size], observed_at, prefix_only)
        })
        .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub fn classify_verified_terraform_states(
    guard: ds_isolation::VersionedLocalFilesGuard<'_>,
    observed_at: &str,
) -> Option<Vec<FormatSnapshot>> {
    use ds_domain::formats::{MAX_TERRAFORM_STATE_BATCH, MAX_TERRAFORM_STATE_BYTES};
    const MAX_COLLECTION_ENTRIES: usize = 4096;

    if guard.file_count() > MAX_TERRAFORM_STATE_BATCH {
        return None;
    }
    let mut buffers = sample_buffers(guard.sample_buffer_sizes(), |_| {
        MAX_TERRAFORM_STATE_BYTES + 1
    })?;
    let sizes = guard.read_into(buffers.iter_mut().map(Vec::as_mut_slice))?;
    buffers
        .iter()
        .zip(sizes)
        .map(|(bytes, size)| {
            let text = std::str::from_utf8(&bytes[..size]).ok()?;
            let text = text.strip_prefix('\u{feff}').unwrap_or(text);
            let mut parser = serde_json::Deserializer::from_str(text);
            let parsed = deserialize_document_with_collections(
                Labels::ROOT,
                &mut parser,
                Some(MAX_COLLECTION_ENTRIES),
            )
            .ok()?;
            parser.end().ok()?;
            let state = terraform_state::detect_validated_json(text)?;
            let mut kinds = state.kinds;
            kinds |= parsed.kinds();
            let mut hint = Hint::new(Format::TerraformStateJson, kinds);
            hint.credential_patterns = credential_patterns::detect(text);
            snapshot_from_hints(observed_at, [hint], None, Vec::new())?
                .with_extended_state_read()?
                .with_terraform_resources(state.resources)
        })
        .collect()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) fn sample_buffers(
    sizes: impl ExactSizeIterator<Item = Option<usize>>,
    max_buffer_size: impl Fn(usize) -> usize,
) -> Option<Zeroizing<Vec<Vec<u8>>>> {
    let mut buffers = Zeroizing::new(Vec::new());
    buffers.try_reserve_exact(sizes.len()).ok()?;
    for (position, size) in sizes.enumerate() {
        let size = size.filter(|&size| size <= max_buffer_size(position))?;
        let mut buffer = Vec::new();
        buffer.try_reserve_exact(size).ok()?;
        buffer.resize(size, 0);
        buffers.push(buffer);
    }
    Some(buffers)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn verified_sample(bytes: &[u8], observed_at: &str, prefix_only: bool) -> Option<FormatSnapshot> {
    if prefix_only {
        return snapshot_from_hints(observed_at, [detect_prefix(bytes)], None, vec![0]);
    }
    snapshot_from_hints(observed_at, [detect(bytes)], None, Vec::new())
}

fn decode_text<'a>(input: &'a [u8], decoded: &'a mut Zeroizing<String>) -> Option<&'a str> {
    let (bytes, word) = if let Some(bytes) = input.strip_prefix(b"\xff\xfe") {
        (bytes, u16::from_le_bytes as fn([u8; 2]) -> u16)
    } else if let Some(bytes) = input.strip_prefix(b"\xfe\xff") {
        (bytes, u16::from_be_bytes as fn([u8; 2]) -> u16)
    } else {
        return std::str::from_utf8(input).ok();
    };
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    decoded.reserve(pairs.len() * 3);
    for scalar in char::decode_utf16(pairs.iter().copied().map(word)) {
        decoded.push(scalar.ok()?);
    }
    Some(decoded.as_str())
}

fn binary_header(input: &[u8]) -> Option<Format> {
    use Format::*;
    if ds_pki::ssh::recognize_krl_header(input) {
        return Some(SshKrlHeader);
    }
    const MAGIC: &[(&[u8], Format)] = &[
        (&crate::kdbx::SIGNATURE, KdbxHeader),
        (b"SQLite format 3\0", SqliteHeader),
        (b"PK\x03\x04", ZipHeader),
        (b"\x1f\x8b\x08", GzipHeader),
    ];
    for &(signature, format) in MAGIC {
        if input.starts_with(signature) {
            return Some(format);
        }
    }
    openpgp::binary_header(input)
}

fn armor_header(line: &str) -> Option<Format> {
    use Format::*;
    if ds_pki::der_format::is_pkcs7_pem_header(line) {
        return Some(Pkcs7Armor);
    }
    Some(match line {
        "-----BEGIN CERTIFICATE-----" => CertificateArmor,
        "-----BEGIN TRUSTED CERTIFICATE-----" => OpensslTrustedCertificateArmor,
        "-----BEGIN PRIVATE KEY-----"
        | "-----BEGIN ENCRYPTED PRIVATE KEY-----"
        | PRIVATE_KEY_PEM_BEGIN => PrivateKeyArmor,
        "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        | "-----BEGIN PGP MESSAGE-----"
        | "-----BEGIN PGP SIGNATURE-----"
        | "-----BEGIN PGP SIGNED MESSAGE-----" => OpenPgpArmor,
        "-----BEGIN PGP PRIVATE KEY BLOCK-----" => OpenPgpSecretKeyArmor,
        _ => return None,
    })
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn detect_prefix(input: &[u8]) -> Hint {
    let format = age::detect(input, true)
        .or_else(|| ansible_vault::detect(input, true))
        .or_else(|| binary_header(input))
        .or_else(|| {
            // A prefix can end in a partial line. Require a complete marker.
            let lines = input
                .split_inclusive(|&byte| byte == b'\n')
                .map_while(|line| {
                    let line = line.strip_suffix(b"\n")?;
                    let line = line.strip_suffix(b"\r").unwrap_or(line);
                    std::str::from_utf8(line).ok()
                });
            if ds_pki::der_format::starts_with_openssl_trusted_pem(lines.clone()) {
                return Some(Format::OpensslTrustedCertificateArmor);
            }
            if ds_pki::der_format::starts_with_certificate_pem(lines) {
                return Some(Format::CertificateArmor);
            }
            let line_end = input.iter().position(|&byte| byte == b'\n')?;
            let line = std::str::from_utf8(&input[..line_end]).ok()?;
            let line = line.trim_start_matches('\u{feff}').trim_end_matches('\r');
            if line == ds_pki::crl::PEM_BEGIN {
                return Some(Format::X509CrlArmor);
            }
            if ds_pki::der_format::is_request_pem_header(line) {
                return Some(Format::CertificateRequestArmor);
            }
            armor_header(line)
        })
        .unwrap_or(Format::UnrecognizedHeader);
    Hint::new(format, CredentialValueKinds::default())
}

fn detect(input: &[u8]) -> Hint {
    detect_with_vault_matches(input, &[]).0
}

fn detect_with_vault_matches(
    input: &[u8],
    vault_ids: &[Option<&str>],
) -> (Hint, std::collections::BTreeSet<usize>) {
    use Format::*;
    let only = |format| {
        (
            Hint::new(format, CredentialValueKinds::default()),
            Default::default(),
        )
    };
    if input.len() > MAX_INPUT {
        return only(Limit);
    }
    if let Some(format) = age::detect(input, false) {
        return only(format);
    }
    if let Some(label) = ansible_vault::envelope(input, false) {
        return (
            Hint::new(AnsibleVaultEnvelope, CredentialValueKinds::default()),
            ansible_vault::matching_declarations(vault_ids, label).collect(),
        );
    }
    if let Some(format) = binary_header(input).or_else(|| ds_pki::der_format::recognize(input)) {
        return only(format);
    }
    if ds_pki::recognize_jks(input) {
        return only(JksKeystore);
    }
    let mut decoded = Zeroizing::new(String::new());
    let Some(text) = decode_text(input, &mut decoded) else {
        return only(Opaque);
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return only(Opaque);
    }
    let raw_text = text.trim_start_matches('\u{feff}');
    let text = raw_text.trim();
    let first_line = text.lines().next();
    if first_line == Some(PRIVATE_KEY_PEM_BEGIN) {
        // A whole-file observation requires the exact armor boundaries.
        return only(
            std::str::from_utf8(input)
                .ok()
                .and_then(recognize_private_key_envelope)
                .unwrap_or(PrivateKeyArmor),
        );
    }
    let pem_armor = ds_pki::der_format::starts_with_certificate_pem(raw_text.lines())
        .then_some(CertificateArmor)
        .or_else(|| {
            ds_pki::der_format::starts_with_openssl_trusted_pem(raw_text.lines())
                .then_some(OpensslTrustedCertificateArmor)
        })
        .or_else(|| first_line.and_then(armor_header));
    if let Some(armor) = pem_armor {
        let format = if matches!(armor, CertificateArmor | OpensslTrustedCertificateArmor)
            && ds_pki::der_format::recognize_openssl_trusted_pem(input)
        {
            OpensslTrustedCertificatePem
        } else if matches!(armor, CertificateArmor | PrivateKeyArmor) {
            ds_pki::der_format::recognize_certificate_or_key_pem(input).unwrap_or(armor)
        } else if armor == Pkcs7Armor && ds_pki::der_format::recognize_pkcs7_pem(input) {
            Pkcs7CertificateBundlePem
        } else {
            armor
        };
        return only(format);
    }
    if first_line == Some(ds_pki::crl::PEM_BEGIN) {
        if ds_pki::crl::recognize_pem(input) {
            return only(X509CrlPem);
        }
        if ds_pki::crl::recognize_pem_bundle(input) {
            return only(X509CrlBundlePem);
        }
    }
    if let Some(format) =
        first_line.and_then(|line| ds_pki::der_format::recognize_request_pem(input, line))
    {
        return only(format);
    }
    if !text.starts_with('{') {
        if recognize_text_certificates(raw_text) {
            return only(SshCertificates);
        }
        match recognize_text_keys(raw_text) {
            Some(InputKind::Public) => return only(SshPublicKeys),
            Some(InputKind::AuthorizedKeys) => return only(SshAuthorizedKeys),
            Some(InputKind::KnownHosts) => return only(SshKnownHosts),
            Some(InputKind::Certificates) => return only(SshCertificates),
            None => {}
        }
    }
    if let Some(observation) = structured::detect_ansible_vault(raw_text, vault_ids) {
        return observation;
    }
    let utf16 = input.starts_with(b"\xff\xfe") || input.starts_with(b"\xfe\xff");
    let mut hint = std::str::from_utf8(input)
        .ok()
        .and_then(|source| {
            java_tls::detect(source)
                .or_else(|| ssh_config::detect(source))
                .or_else(|| gnupg::detect(source))
                .or_else(|| apache_auth::detect_config(source))
                .or_else(|| apache_tls::detect(source))
                .or_else(|| nginx_tls::detect(source))
                .or_else(|| openvpn::detect(source))
                .or_else(|| networkmanager::detect(source))
                .or_else(|| ansible_vault_config::detect(source))
                .or_else(|| git_credentials::detect_config(source))
                .or_else(|| wireguard::detect(source.trim_start_matches('\u{feff}')))
                .or_else(|| postgres_service::detect(source))
                .or_else(|| postgres_tls::detect(source))
                .or_else(|| password_files::detect_http_credential_urls(source))
        })
        .unwrap_or_else(|| detect_text(raw_text, text, utf16));
    if hint.format != SopsDocument {
        for pattern in credential_patterns::detect(raw_text).iter() {
            hint.credential_patterns.insert(pattern);
        }
    }
    (hint, Default::default())
}

fn detect_text(raw_text: &str, text: &str, utf16: bool) -> Hint {
    use Format::*;
    if !utf16 {
        if let Some(fields) = crate::kubernetes::manifest_hints(raw_text) {
            return Hint::new(KubernetesManifest, fields);
        }
    }
    if text.starts_with('<') {
        if let Some(hint) =
            maven::detect(raw_text, utf16).or_else(|| xml_config::detect(raw_text, utf16))
        {
            return hint;
        }
    }
    if !text.starts_with(['{', '[']) {
        if let Some(hint) = npm_auth::detect(raw_text) {
            return hint;
        }
        if let Some(hint) = password_files::detect(raw_text) {
            return hint;
        }
    }
    if let Some(hint) = systemd::detect(raw_text) {
        return hint;
    }
    if !utf16 {
        if let Some(hint) = aws_profile::detect(raw_text)
            .or_else(|| python_registry::detect(raw_text))
            .or_else(|| password_files::htpasswd::detect(raw_text))
        {
            return hint;
        }
    }
    if let Some(hint) = dockerfile::detect(raw_text) {
        return hint;
    }
    if !utf16 && !text.starts_with(['{', '[', '<']) && !text.starts_with("---") {
        if let Some(hint) = gradle::detect(raw_text) {
            return hint;
        }
    }
    let toml_labels = if utf16 { Labels::ROOT } else { Labels::TOML };
    if text.starts_with(['{', '[']) {
        let mut de = serde_json::Deserializer::from_str(text);
        let format = if text.starts_with('{') {
            JsonObject
        } else {
            JsonArray
        };
        let result = deserialize_document(Labels::manifest(text), &mut de).and_then(|findings| {
            de.end().map_err(|_| DocumentError::Invalid)?;
            Ok(findings)
        });
        return match result {
            Ok(findings) => {
                if let Some(hint) = findings.sops.hint() {
                    return hint;
                }
                if findings.kubeconfig.recognizes(findings.v1) {
                    return Hint::new(Kubeconfig, findings.kubeconfig.fields);
                }
                if findings.compose {
                    return Hint::new(ComposeManifest, findings.kinds());
                }
                if format == JsonObject && findings.terraform_state_candidate {
                    if let Some(state) = terraform_state::detect_validated_json(text) {
                        let mut kinds = state.kinds;
                        kinds |= findings.kinds();
                        return Hint::new(TerraformStateJson, kinds);
                    }
                }
                if format == JsonObject {
                    if findings.registry_candidate {
                        if let Some((mut kinds, details)) =
                            registry_auth::detect_validated_json(text)
                        {
                            kinds |= findings.kinds();
                            let mut hint = Hint::new(RegistryAuthJson, kinds);
                            hint.registry_auth = Some(details);
                            return hint;
                        }
                    } else if findings.dockercfg_candidate {
                        if let Some((mut kinds, details)) =
                            registry_auth::detect_validated_dockercfg(text)
                        {
                            kinds |= findings.kinds();
                            let mut hint = Hint::new(DockerCfgJson, kinds);
                            hint.registry_auth = Some(details);
                            return hint;
                        }
                    }
                }
                let google = (format == JsonObject && findings.google_credentials_candidate)
                    .then(|| google_credentials::detect_validated_json(text))
                    .flatten();
                let google_external = format == JsonObject
                    && findings.google_credentials_candidate
                    && google.is_none()
                    && google_external_account::has_file_source(text);
                let mut kinds = findings.kinds();
                if let Some(google_kinds) = google {
                    Hint::new(GoogleCredentialsJson, google_kinds)
                } else if google_external {
                    kinds |= CredentialValueKind::Reference.into();
                    Hint::new(GoogleExternalAccountJson, kinds)
                } else {
                    Hint::new(format, kinds)
                }
            }
            // A section header can resemble an array on its first line.
            // Prefer a complete JSON document or its own resource limit.
            Err(DocumentError::Invalid) if format == JsonArray => {
                structured::detect(text, toml_labels)
                    .unwrap_or_else(|| Hint::document(format, Err(DocumentError::Invalid)))
            }
            Err(error) => Hint::document(format, Err(error)),
        };
    }
    let structured = structured::detect(text, toml_labels);
    if !utf16
        && structured
            .as_ref()
            .is_none_or(|hint| hint.format == Malformed)
    {
        if let Some(hint) = java_properties::detect(raw_text) {
            return hint;
        }
    }
    if let Some(hint) = structured {
        return hint;
    }
    let mut format = OtherText;
    let mut kinds = CredentialValueKinds::default();
    for line in text.lines() {
        let line = line.trim();
        let Some((key, value)) = line.strip_prefix("export ").unwrap_or(line).split_once('=')
        else {
            continue;
        };
        let key = key.trim();
        if key.is_empty()
            || key.as_bytes()[0].is_ascii_digit()
            || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            continue;
        }
        format = AssignmentText;
        if field(key) {
            kinds |= config_value::assignment(value).into();
        }
    }
    Hint::new(format, kinds)
}
