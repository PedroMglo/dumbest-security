//! Portable, report-local Kubernetes declarations. No manifest names or values.
pub mod comparison;
pub mod transfer;

use crate::{
    formats::{lineage::RecordedFormatSources, CredentialValueKinds},
    graph::timestamp,
    wire, x509, RunId,
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU16;

pub const MAX_BYTES: usize = 64 * 1024;
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
pub const MAX_OBJECTS: usize = 64;
pub const MAX_RECORDS: usize = 512;
pub const MAX_REGISTRY_ENTRIES: u16 = 128;
pub const PAGE_SIZE: usize = 100;
pub type Id = NonZeroU16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Location {
    EnvironmentKey,
    EnvironmentSource,
    SecretVolume,
    ProjectedVolume,
    ImagePull,
    IngressTls,
    ServiceAccountImagePull,
    SecretVolumeSubPath,
    ProjectedVolumeSubPath,
    SecretVolumeSubPathExpression,
    ProjectedVolumeSubPathExpression,
}

impl Location {
    pub fn is_image_pull(self) -> bool {
        matches!(self, Self::ImagePull | Self::ServiceAccountImagePull)
    }

    pub fn is_sub_path_expression(self) -> bool {
        matches!(
            self,
            Self::SecretVolumeSubPathExpression | Self::ProjectedVolumeSubPathExpression
        )
    }

    fn is_sub_path(self) -> bool {
        matches!(
            self,
            Self::SecretVolumeSubPath | Self::ProjectedVolumeSubPath
        ) || self.is_sub_path_expression()
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadKind {
    #[default]
    PodSpec,
    Ingress,
}

impl WorkloadKind {
    fn is_pod_spec(&self) -> bool {
        *self == Self::PodSpec
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub secret: Id,
    /// Zero selects the whole Secret. Positive positions select a key.
    pub key: u16,
    pub location: Location,
    pub optional: bool,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Secret {
    pub scope: Id,
    pub name: Id,
    /// The declared keys occupy positions 1 through this count.
    pub keys: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum TlsEvidence {
    Missing {},
    Unavailable {},
    Observed {
        #[serde(deserialize_with = "wire::records")]
        certificates: Vec<x509::CertificateValidity>,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsCertificates {
    /// One-based position in the snapshot's Secret inventory.
    pub secret: Id,
    /// One-based position of the certificate field among that Secret's keys.
    #[serde(
        default,
        deserialize_with = "present_id",
        skip_serializing_if = "Option::is_none"
    )]
    pub certificate_key: Option<Id>,
    #[serde(deserialize_with = "wire::record")]
    pub evidence: TlsEvidence,
}

fn present_id<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<Id>, D::Error> {
    Id::deserialize(deserializer).map(Some)
}

impl TlsCertificates {
    fn validate(&self, secrets: &[Secret]) -> Option<()> {
        let secret = secrets.get(usize::from(self.secret.get()) - 1)?;
        if self
            .certificate_key
            .is_some_and(|key| key.get() > secret.keys)
        {
            return None;
        }
        match &self.evidence {
            TlsEvidence::Missing {} => self.certificate_key.is_none().then_some(()),
            TlsEvidence::Unavailable {} => (secret.keys > 0).then_some(()),
            TlsEvidence::Observed { certificates } => {
                if secret.keys == 0 || !(1..=x509::MAX_ITEMS).contains(&certificates.len()) {
                    return None;
                }
                for certificate in certificates {
                    if certificate.not_before > certificate.not_after {
                        return None;
                    }
                    x509::instant(certificate.not_before)?;
                    x509::instant(certificate.not_after)?;
                }
                Some(())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrySecretKind {
    DockerConfigJson,
    DockerCfg,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum RegistryEvidence {
    Missing {},
    Unavailable {},
    Observed {
        entries: u16,
        credential_value_kinds: CredentialValueKinds,
    },
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryCredential {
    /// One-based position in the snapshot's Secret inventory.
    pub secret: Id,
    pub kind: RegistrySecretKind,
    #[serde(deserialize_with = "wire::record")]
    pub evidence: RegistryEvidence,
}

impl RegistryCredential {
    fn validate(&self, secrets: &[Secret]) -> Option<()> {
        let secret = secrets.get(usize::from(self.secret.get()) - 1)?;
        match self.evidence {
            RegistryEvidence::Missing {} => Some(()),
            RegistryEvidence::Unavailable {} => (secret.keys > 0).then_some(()),
            RegistryEvidence::Observed {
                entries,
                credential_value_kinds,
            } => (secret.keys > 0
                && entries <= MAX_REGISTRY_ENTRIES
                && (entries > 0 || credential_value_kinds.is_empty()))
            .then_some(()),
        }
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    pub scope: Id,
    #[serde(default, skip_serializing_if = "WorkloadKind::is_pod_spec")]
    pub kind: WorkloadKind,
    #[serde(deserialize_with = "wire::records")]
    pub selectors: Vec<Selector>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAccountSelection {
    Named,
    Defaulted,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountPull {
    pub scope: Id,
    pub file: u8,
    pub secrets: Vec<Id>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImagePullAssignment {
    pub workload: Id,
    pub account: Id,
    pub selection: ServiceAccountSelection,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountPulls {
    #[serde(deserialize_with = "wire::records")]
    pub accounts: Vec<ServiceAccountPull>,
    #[serde(deserialize_with = "wire::records")]
    pub assignments: Vec<ImagePullAssignment>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ServiceAccountOrigin {
    pub account: Id,
    pub occurrence: u32,
    pub selection: ServiceAccountSelection,
}

/// Positions in the approved file list, in Secret and workload inventory order.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectSources {
    pub secrets: Vec<u8>,
    pub workloads: Vec<u8>,
}

impl ObjectSources {
    fn validate(&self, snapshot: &Snapshot, files: usize) -> Option<()> {
        if self.secrets.len() != snapshot.secrets.len()
            || self.workloads.len() != snapshot.workloads.len()
        {
            return None;
        }
        let mut used = vec![false; files];
        for slots in [&self.secrets, &self.workloads] {
            if !slots.is_sorted() {
                return None;
            }
            for &slot in slots {
                *used.get_mut(usize::from(slot))? = true;
            }
        }
        for account in snapshot.service_accounts() {
            *used.get_mut(usize::from(account.file))? = true;
        }
        (used.iter().filter(|&&used| !used).count() <= snapshot.skipped_objects).then_some(())
    }
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    schema_version: u8,
    observed_at: String,
    skipped_objects: usize,
    #[serde(deserialize_with = "wire::records")]
    secrets: Vec<Secret>,
    #[serde(deserialize_with = "wire::records")]
    workloads: Vec<Workload>,
    #[serde(
        default,
        deserialize_with = "read_recorded_sources",
        skip_serializing_if = "Option::is_none"
    )]
    recorded_sources: Option<RecordedFormatSources>,
    #[serde(
        default,
        deserialize_with = "read_object_sources",
        skip_serializing_if = "Option::is_none"
    )]
    object_sources: Option<ObjectSources>,
    #[serde(
        default,
        deserialize_with = "read_tls_certificates",
        skip_serializing_if = "Option::is_none"
    )]
    tls_certificates: Option<Vec<TlsCertificates>>,
    #[serde(
        default,
        deserialize_with = "read_registry_credentials",
        skip_serializing_if = "Option::is_none"
    )]
    registry_credentials: Option<Vec<RegistryCredential>>,
    #[serde(
        default,
        deserialize_with = "wire::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    service_account_pulls: Option<ServiceAccountPulls>,
}

fn read_recorded_sources<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RecordedFormatSources>, D::Error> {
    wire::record(deserializer).map(Some)
}

fn read_object_sources<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ObjectSources>, D::Error> {
    wire::record(deserializer).map(Some)
}

fn read_tls_certificates<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<TlsCertificates>>, D::Error> {
    wire::records(deserializer).map(Some)
}

fn read_registry_credentials<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<RegistryCredential>>, D::Error> {
    wire::records(deserializer).map(Some)
}

fn slot<T: Default>(positions: &mut Vec<T>, id: Id) -> Option<&mut T> {
    let index = usize::from(id.get()) - 1;
    if index == positions.len() {
        positions.push(T::default());
    }
    positions.get_mut(index)
}

impl Snapshot {
    fn unrecorded_version(workloads: &[Workload]) -> u8 {
        if workloads
            .iter()
            .any(|workload| workload.kind == WorkloadKind::Ingress)
        {
            2
        } else {
            1
        }
    }

    pub fn new(
        at: &str,
        skipped_objects: usize,
        secrets: Vec<Secret>,
        workloads: Vec<Workload>,
    ) -> Option<Self> {
        let mut snapshot = Self {
            schema_version: Self::unrecorded_version(&workloads),
            observed_at: at.into(),
            skipped_objects,
            secrets,
            workloads,
            recorded_sources: None,
            object_sources: None,
            tls_certificates: None,
            registry_credentials: None,
            service_account_pulls: None,
        };
        snapshot.schema_version = snapshot.expected_version()?;
        snapshot.validate()?;
        Some(snapshot)
    }

    pub fn observed_at(&self) -> &str {
        &self.observed_at
    }

    pub fn skipped_objects(&self) -> usize {
        self.skipped_objects
    }

    pub fn secrets(&self) -> &[Secret] {
        &self.secrets
    }

    pub fn workloads(&self) -> &[Workload] {
        &self.workloads
    }

    pub fn recorded_sources(&self) -> Option<&RecordedFormatSources> {
        self.recorded_sources.as_ref()
    }

    pub fn object_sources(&self) -> Option<&ObjectSources> {
        self.object_sources.as_ref()
    }

    pub fn tls_certificates(&self) -> &[TlsCertificates] {
        self.tls_certificates.as_deref().unwrap_or_default()
    }

    pub fn tls_evidence(&self, secret: Id) -> Option<&TlsEvidence> {
        Some(&self.tls_certificate_record(secret)?.evidence)
    }

    pub fn tls_certificate_record(&self, secret: Id) -> Option<&TlsCertificates> {
        let entries = self.tls_certificates();
        let index = entries
            .binary_search_by_key(&secret, |entry| entry.secret)
            .ok()?;
        entries.get(index)
    }

    pub fn registry_credentials(&self) -> &[RegistryCredential] {
        self.registry_credentials.as_deref().unwrap_or_default()
    }

    fn service_accounts(&self) -> &[ServiceAccountPull] {
        self.service_account_pulls
            .as_ref()
            .map(|pulls| pulls.accounts.as_slice())
            .unwrap_or_default()
    }

    fn pull_assignment(
        &self,
        workload: usize,
    ) -> Option<(&ImagePullAssignment, &ServiceAccountPull)> {
        let pulls = self.service_account_pulls.as_ref()?;
        let id = Id::new(u16::try_from(workload.checked_add(1)?).ok()?)?;
        let index = pulls
            .assignments
            .binary_search_by_key(&id, |assignment| assignment.workload)
            .ok()?;
        let assignment = &pulls.assignments[index];
        let account = pulls
            .accounts
            .get(usize::from(assignment.account.get()) - 1)?;
        Some((assignment, account))
    }

    pub fn service_account_origin(&self, workload: usize) -> Option<ServiceAccountOrigin> {
        let (assignment, account) = self.pull_assignment(workload)?;
        Some(ServiceAccountOrigin {
            account: assignment.account,
            occurrence: self.file_occurrence(account.file)?,
            selection: assignment.selection,
        })
    }

    pub fn selectors(&self, workload: usize) -> impl Iterator<Item = Selector> + '_ {
        let direct = self
            .workloads
            .get(workload)
            .into_iter()
            .flat_map(|workload| workload.selectors.iter().copied());
        let inherited = self
            .pull_assignment(workload)
            .into_iter()
            .flat_map(|(_, account)| {
                account.secrets.iter().map(|&secret| Selector {
                    secret,
                    key: 0,
                    location: Location::ServiceAccountImagePull,
                    optional: false,
                })
            });
        direct.chain(inherited)
    }

    pub fn with_recorded_sources(mut self, sources: RecordedFormatSources) -> Option<Self> {
        if self.recorded_sources.is_some() {
            return None;
        }
        self.recorded_sources = Some(sources);
        self.schema_version = self.expected_version()?;
        self.validate()?;
        Some(self)
    }

    pub fn with_object_sources(mut self, sources: ObjectSources) -> Option<Self> {
        if self.object_sources.is_some() || self.recorded_sources.is_none() {
            return None;
        }
        self.object_sources = Some(sources);
        self.schema_version = self.expected_version()?;
        self.validate()?;
        Some(self)
    }

    pub fn with_tls_certificates(mut self, certificates: Vec<TlsCertificates>) -> Option<Self> {
        if self.base_version()? != 4 {
            return None;
        }
        if !certificates.is_empty() {
            self.tls_certificates = Some(certificates);
            self.schema_version = self.expected_version()?;
            self.validate()?;
        }
        Some(self)
    }

    pub fn with_registry_credentials(
        mut self,
        credentials: Vec<RegistryCredential>,
    ) -> Option<Self> {
        if !matches!(self.base_version()?, 4 | 5) {
            return None;
        }
        if !credentials.is_empty() {
            self.registry_credentials = Some(credentials);
            self.schema_version = self.expected_version()?;
            self.validate()?;
        }
        Some(self)
    }

    pub fn with_service_account_pulls(mut self, pulls: ServiceAccountPulls) -> Option<Self> {
        if !matches!(self.base_version()?, 4..=6) {
            return None;
        }
        self.skipped_objects = self.skipped_objects.checked_sub(pulls.accounts.len())?;
        self.service_account_pulls = Some(pulls);
        self.schema_version = self.expected_version()?;
        self.validate()?;
        Some(self)
    }

    pub fn secret_occurrence(&self, index: usize) -> Option<u32> {
        self.file_occurrence(*self.object_sources.as_ref()?.secrets.get(index)?)
    }

    pub fn workload_occurrence(&self, index: usize) -> Option<u32> {
        self.file_occurrence(*self.object_sources.as_ref()?.workloads.get(index)?)
    }

    fn file_occurrence(&self, slot: u8) -> Option<u32> {
        self.recorded_sources.as_ref()?.ordinal(u16::from(slot))
    }

    fn requests(&self) -> usize {
        (0..self.workloads.len())
            .map(|index| self.selectors(index).count())
            .sum()
    }

    fn validate_service_account_pulls(&self, scopes: &mut [Vec<u16>]) -> Option<()> {
        let Some(pulls) = &self.service_account_pulls else {
            return Some(());
        };
        if pulls.accounts.is_empty() || pulls.assignments.len() > self.workloads.len() {
            return None;
        }
        let mut previous_workload = 0;
        let mut used_accounts = 0;
        for assignment in &pulls.assignments {
            let workload_index = usize::from(assignment.workload.get());
            let account_index = usize::from(assignment.account.get());
            if workload_index <= previous_workload || account_index > used_accounts + 1 {
                return None;
            }
            previous_workload = workload_index;
            used_accounts = used_accounts.max(account_index);
            let workload = self.workloads.get(workload_index - 1)?;
            let account = pulls.accounts.get(account_index - 1)?;
            if workload.kind != WorkloadKind::PodSpec
                || workload.scope != account.scope
                || workload
                    .selectors
                    .iter()
                    .any(|selector| selector.location.is_image_pull())
            {
                return None;
            }
        }
        if used_accounts != pulls.accounts.len() {
            return None;
        }
        for account in &pulls.accounts {
            let names = scopes.get_mut(usize::from(account.scope.get()) - 1)?;
            if account.secrets.is_empty() {
                return None;
            }
            for &secret in &account.secrets {
                slot(names, secret)?;
            }
        }
        Some(())
    }

    fn base_version(&self) -> Option<u8> {
        Some(
            match (
                &self.recorded_sources,
                &self.object_sources,
                &self.tls_certificates,
                &self.registry_credentials,
                &self.service_account_pulls,
            ) {
                (None, None, None, None, None) => Self::unrecorded_version(&self.workloads),
                (Some(_), None, None, None, None) => 3,
                (Some(_), Some(_), None, None, None) => 4,
                (Some(_), Some(_), Some(_), None, None) => 5,
                (Some(_), Some(_), _, Some(_), None) => 6,
                (Some(_), Some(_), _, _, Some(_)) => 7,
                _ => return None,
            },
        )
    }

    fn expected_version(&self) -> Option<u8> {
        let base = self.base_version()?;
        if self
            .tls_certificates()
            .iter()
            .any(|entry| entry.certificate_key.is_some())
        {
            return Some(9);
        }
        Some(
            if self.workloads.iter().any(|workload| {
                workload
                    .selectors
                    .iter()
                    .any(|selector| selector.location.is_sub_path())
            }) {
                8
            } else {
                base
            },
        )
    }

    pub fn validate(&self) -> Option<()> {
        if self.schema_version != self.expected_version()?
            || self.observed_at.len() > 64
            || self.skipped_objects > MAX_OBJECTS
            || self.secrets.len() > MAX_OBJECTS
            || self.workloads.len() > MAX_OBJECTS
            || self.service_accounts().len() > MAX_OBJECTS
            || !(1..=MAX_OBJECTS).contains(
                &(self.skipped_objects
                    + self.secrets.len()
                    + self.workloads.len()
                    + self.service_accounts().len()),
            )
            || self.requests() > MAX_RECORDS
            || self
                .secrets
                .iter()
                .map(|s| usize::from(s.keys) + 1)
                .sum::<usize>()
                > MAX_RECORDS
        {
            return None;
        }
        timestamp(&self.observed_at).ok()?;
        if let Some(sources) = &self.recorded_sources {
            let files = sources.ordinals.len();
            if !(1..=self.skipped_objects
                + self.secrets.len()
                + self.workloads.len()
                + self.service_accounts().len())
                .contains(&files)
            {
                return None;
            }
            sources.validate_capture(&self.observed_at, files)?;
            if let Some(objects) = &self.object_sources {
                objects.validate(self, files)?;
            }
        }
        if let Some(certificates) = &self.tls_certificates {
            if certificates.is_empty() || certificates.len() > self.secrets.len() {
                return None;
            }
            let mut last = 0;
            for certificate in certificates {
                if certificate.secret.get() <= last
                    || (self.schema_version == 9
                        && !matches!(certificate.evidence, TlsEvidence::Missing {})
                        && certificate.certificate_key.is_none())
                {
                    return None;
                }
                last = certificate.secret.get();
                certificate.validate(&self.secrets)?;
            }
        }
        if let Some(credentials) = &self.registry_credentials {
            if credentials.is_empty() || credentials.len() > self.secrets.len() {
                return None;
            }
            let mut last = 0;
            for credential in credentials {
                if credential.secret.get() <= last || self.tls_evidence(credential.secret).is_some()
                {
                    return None;
                }
                last = credential.secret.get();
                credential.validate(&self.secrets)?;
            }
        }

        // Names are scoped to a namespace. Key positions are scoped to a name.
        // New names and unresolved keys occupy the next available position.
        let mut scopes = Vec::<Vec<u16>>::new();
        for secret in &self.secrets {
            let names = slot(&mut scopes, secret.scope)?;
            if usize::from(secret.name.get()) != names.len() + 1 {
                return None;
            }
            names.push(secret.keys);
        }
        for workload in &self.workloads {
            let names = slot(&mut scopes, workload.scope)?;
            for selector in &workload.selectors {
                let shape = match (workload.kind, selector.location) {
                    (WorkloadKind::Ingress, Location::IngressTls)
                    | (WorkloadKind::PodSpec, Location::ImagePull) => {
                        selector.key == 0 && !selector.optional
                    }
                    (WorkloadKind::Ingress, _)
                    | (
                        WorkloadKind::PodSpec,
                        Location::IngressTls | Location::ServiceAccountImagePull,
                    ) => false,
                    (
                        WorkloadKind::PodSpec,
                        Location::EnvironmentKey
                        | Location::SecretVolumeSubPath
                        | Location::ProjectedVolumeSubPath,
                    ) => selector.key != 0,
                    (
                        WorkloadKind::PodSpec,
                        Location::EnvironmentSource
                        | Location::SecretVolumeSubPathExpression
                        | Location::ProjectedVolumeSubPathExpression,
                    ) => selector.key == 0,
                    (WorkloadKind::PodSpec, Location::SecretVolume | Location::ProjectedVolume) => {
                        true
                    }
                };
                let key = slot(names, selector.secret)?;
                if !shape || selector.key > *key + 1 {
                    return None;
                }
                *key = (*key).max(selector.key);
            }
        }
        self.validate_service_account_pulls(&mut scopes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let wire::Object(snapshot): wire::Object<Self> = serde_json::from_slice(bytes).ok()?;
        snapshot.validate()?;
        Some(snapshot)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() < MAX_BYTES).then_some(bytes)
    }

    pub fn decode_stored(bytes: &[u8]) -> Option<Self> {
        let snapshot = Self::decode(bytes)?;
        (snapshot.encode()?.as_slice() == bytes).then_some(snapshot)
    }

    pub fn stored_summary(run: &RunId, bytes: &[u8]) -> Option<Summary> {
        Some(Self::decode_stored(bytes)?.summary(run))
    }

    pub fn summary(self, run: &RunId) -> Summary {
        Summary {
            run: run.as_str().into(),
            requests: self.requests(),
            secrets: self.secrets.len(),
            workloads: self.workloads.len(),
            skipped_objects: self.skipped_objects,
            observed_at: self.observed_at,
        }
    }
}

pub fn recorded_sizes_fit(mut sizes: impl ExactSizeIterator<Item = u64>) -> bool {
    (1..=MAX_OBJECTS).contains(&sizes.len())
        && sizes
            .try_fold(0u64, |total, size| {
                (size != 0).then_some(())?;
                total
                    .checked_add(size)
                    .filter(|sum| *sum <= MAX_INPUT_BYTES as u64)
            })
            .is_some()
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub run: String,
    pub observed_at: String,
    pub secrets: usize,
    pub workloads: usize,
    pub requests: usize,
    pub skipped_objects: usize,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub schema_version: u8,
    pub runs: Vec<Summary>,
    pub next_after: Option<String>,
}

impl Page {
    pub fn from_window(mut runs: Vec<Summary>) -> Option<Self> {
        if runs.len() > PAGE_SIZE + 1 {
            return None;
        }
        let next_after = if runs.len() > PAGE_SIZE {
            runs.truncate(PAGE_SIZE);
            Some(runs.last()?.run.clone())
        } else {
            None
        };
        Some(Self {
            schema_version: 1,
            runs,
            next_after,
        })
    }
}

pub trait Store {
    type Error;
    fn put_kubernetes(&mut self, run: &RunId, snapshot: &Snapshot) -> Result<(), Self::Error>;
    fn read_kubernetes(&self, run: &RunId) -> Result<Option<Snapshot>, Self::Error>;
    fn list_kubernetes(&self, after: Option<&RunId>) -> Result<Page, Self::Error>;
}
