//! Reviewed Java TLS file declarations and X.509 observations in one capture.
pub mod workloads;
use super::{
    projection::append_recorded_file_memberships, CertificatePosition, Pkcs12Coverage,
    Pkcs12FileCoverage, RecordedCertificateSources, X509Snapshot,
};
use crate::{
    formats::{
        lineage::{java_tls_files::JavaTlsSource, FileReference, FormatLineage},
        Format,
    },
    graph::{
        timestamp, Confidence, Coverage, Graph, Method, Node, Observation, Relation, Relationship,
        ScanRun, SourceType,
    },
    snapshot::DOMAIN,
};
use serde::{Deserialize, Serialize};

pub const MAX_INPUT_BYTES: usize =
    crate::formats::lineage::MAX_BYTES + super::MAX_SNAPSHOT_BYTES + 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub enum JavaStore {
    Selected {
        ordinal: u32,
        jks_observed: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pkcs12_observed: bool,
    },
    Unselected {},
    Deferred {},
    Empty {},
}

impl JavaStore {
    pub fn observed_format(self) -> Option<Format> {
        match self {
            Self::Selected {
                jks_observed: true,
                pkcs12_observed: false,
                ..
            } => Some(Format::JksKeystore),
            Self::Selected {
                jks_observed: false,
                pkcs12_observed: true,
                ..
            } => Some(Format::Pkcs12Der),
            _ => None,
        }
    }

    pub fn ordinal(self) -> Option<u32> {
        match self {
            Self::Selected { ordinal, .. } => Some(ordinal),
            _ => None,
        }
    }

    pub fn certificate_positions(
        self,
        sources: &RecordedCertificateSources,
    ) -> impl Iterator<Item = CertificatePosition> + '_ {
        self.certificate_positions_with_coverage(sources, None)
    }

    pub fn certificate_positions_with_coverage<'a>(
        self,
        sources: &'a RecordedCertificateSources,
        coverage: Option<&Pkcs12Coverage>,
    ) -> impl Iterator<Item = CertificatePosition> + 'a + use<'a> {
        let ordinal = self.ordinal().filter(|&ordinal| {
            self.observed_format().is_some()
                || coverage
                    .and_then(|coverage| coverage.unread_encrypted_safes_at(ordinal))
                    .is_some()
        });
        sources
            .positions()
            .filter(move |position| Some(position.ordinal) == ordinal)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JavaTlsStores {
    pub configuration_ordinal: u32,
    pub observed_at: String,
    #[serde(default, skip_serializing_if = "JavaTlsSource::is_arguments")]
    configuration_source: JavaTlsSource,
    #[serde(
        default,
        deserialize_with = "super::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub key_store: Option<JavaStore>,
    #[serde(
        default,
        deserialize_with = "super::optional_record",
        skip_serializing_if = "Option::is_none"
    )]
    pub trust_store: Option<JavaStore>,
}

impl JavaTlsStores {
    pub fn configuration_source(&self) -> &'static str {
        match self.configuration_source {
            JavaTlsSource::Arguments => "arguments",
            JavaTlsSource::Properties => "properties",
        }
    }

    pub fn selected_ordinals(&self) -> impl Iterator<Item = u32> + '_ {
        std::iter::once(self.configuration_ordinal)
            .chain(self.targets().filter_map(|(store, _)| store.ordinal()))
    }

    fn from_lineage(
        lineage: &FormatLineage,
        certificates: &RecordedCertificateSources,
    ) -> Option<Self> {
        let roles = lineage.java_tls_files()?;
        let config = lineage.recorded_sources()?;
        if config.capture != certificates.capture {
            return None;
        }
        let role = |reference| {
            Some(match reference {
                FileReference::Selected { occurrence } => {
                    let evidence = lineage
                        .format()
                        .sample_evidence(u8::try_from(occurrence).ok()?)?;
                    JavaStore::Selected {
                        ordinal: config.ordinal(occurrence)?,
                        jks_observed: !evidence.prefix_only
                            && evidence.observations.contains(&Format::JksKeystore.label()),
                        pkcs12_observed: !evidence.prefix_only
                            && evidence.observations.contains(&Format::Pkcs12Der.label()),
                    }
                }
                FileReference::Unselected {} => JavaStore::Unselected {},
                FileReference::Deferred {} => JavaStore::Deferred {},
                FileReference::Empty {} => JavaStore::Empty {},
            })
        };
        let map_role = |reference| match reference {
            Some(reference) => Some(Some(role(reference)?)),
            None => Some(None),
        };
        Some(Self {
            configuration_ordinal: config.ordinal(0)?,
            observed_at: lineage.format().observed_at().into(),
            configuration_source: lineage.java_tls_source()?,
            key_store: map_role(roles.key_store)?,
            trust_store: map_role(roles.trust_store)?,
        })
    }

    pub(super) fn validate(
        &self,
        sources: &RecordedCertificateSources,
        gaps: &[Pkcs12FileCoverage],
    ) -> Option<()> {
        let capture = &sources.capture;
        if self.configuration_ordinal >= capture.candidates
            || self.observed_at.len() > 64
            || timestamp(&self.observed_at).ok()? < timestamp(&capture.completed_at).ok()?
            || (self.key_store.is_none() && self.trust_store.is_none())
            || gaps
                .iter()
                .any(|file| file.ordinal == self.configuration_ordinal)
        {
            return None;
        }
        let key = self.key_store.and_then(JavaStore::ordinal);
        let trust = self.trust_store.and_then(JavaStore::ordinal);
        if key.is_some() && key == trust && self.key_store != self.trust_store {
            return None;
        }
        if [self.key_store, self.trust_store]
            .into_iter()
            .flatten()
            .any(|store| match store {
                JavaStore::Selected {
                    ordinal,
                    jks_observed: true,
                    pkcs12_observed,
                } => pkcs12_observed || gaps.iter().any(|file| file.ordinal == ordinal),
                _ => false,
            })
        {
            return None;
        }
        [key, trust]
            .into_iter()
            .flatten()
            .all(|ordinal| ordinal < capture.candidates && ordinal != self.configuration_ordinal)
            .then_some(())
    }

    pub fn roles(&self) -> impl Iterator<Item = (&'static str, JavaStore)> {
        [
            ("Key store", self.key_store),
            ("Trust store", self.trust_store),
        ]
        .into_iter()
        .filter_map(|(name, store)| Some((name, store?)))
    }

    fn targets(&self) -> impl Iterator<Item = (JavaStore, &'static str)> {
        let key = self.key_store.filter(|store| store.ordinal().is_some());
        let trust = self.trust_store.filter(|store| store.ordinal().is_some());
        [
            key.map(|store| {
                (
                    store,
                    if key == trust {
                        "synthetic.java-key-and-trust-store-file.v1"
                    } else {
                        "synthetic.java-key-store-file.v1"
                    },
                )
            }),
            trust
                .filter(|store| Some(*store) != key)
                .map(|store| (store, "synthetic.java-trust-store-file.v1")),
        ]
        .into_iter()
        .flatten()
    }

    pub(super) fn apply(
        &self,
        graph: &mut Graph,
        sources: &RecordedCertificateSources,
        inventory_run: &str,
        inventory_at: &str,
    ) -> Option<()> {
        const WORKLOAD: &str = "workload.java";
        let component = self.configuration_source.id_component();
        let source = format!("source.{component}");
        let run = format!("run.{component}");
        let config_evidence = format!("observation.{component}-configuration");
        let config = sources.file_resource_id(self.configuration_ordinal);
        graph.nodes.extend([
            Node::Source {
                id: source.clone(),
                source_type: SourceType::Filesystem,
                domain_id: DOMAIN.into(),
            },
            Node::Workload {
                id: WORKLOAD.into(),
                domain_id: DOMAIN.into(),
            },
            Node::Resource {
                id: config.clone(),
                domain_id: DOMAIN.into(),
            },
        ]);
        graph.scan_runs.push(ScanRun {
            id: run.clone(),
            source_id: source,
            started_at: self.observed_at.clone(),
            completed_at: Some(self.observed_at.clone()),
            coverage: Coverage::Partial,
        });
        graph.observations.push(Observation {
            id: config_evidence.clone(),
            scan_run_id: run.clone(),
            subject_id: WORKLOAD.into(),
            method: Method::SyntheticTest,
            observed_at: self.observed_at.clone(),
            rule_id: self.configuration_source.rule().into(),
        });
        let reference = |to_id, observation_ids| Relationship {
            id: format!("reference.java.{to_id}"),
            from_id: WORKLOAD.into(),
            to_id,
            relation: Relation::References,
            confidence: Confidence::Declared,
            observation_ids,
            observed_at: self.observed_at.clone(),
            valid_from: Some(self.observed_at.clone()),
            valid_to: None,
        };
        graph
            .relationships
            .push(reference(config, vec![config_evidence.clone()]));
        for (store, rule) in self.targets() {
            let file = sources.file_resource_id(store.ordinal()?);
            graph.nodes.push(Node::Resource {
                id: file.clone(),
                domain_id: DOMAIN.into(),
            });
            let declaration = format!("observation.java.{file}");
            graph.observations.push(Observation {
                id: declaration.clone(),
                scan_run_id: run.clone(),
                subject_id: file.clone(),
                method: Method::StaticReference,
                observed_at: self.observed_at.clone(),
                rule_id: rule.into(),
            });
            graph.relationships.push(reference(
                file.clone(),
                vec![config_evidence.clone(), declaration],
            ));
            append_recorded_file_memberships(
                graph,
                inventory_run,
                inventory_at,
                &file,
                store.certificate_positions(sources),
            );
        }
        Some(())
    }

    fn add_configuration_dependencies(
        &self,
        graph: &mut Graph,
        sources: &RecordedCertificateSources,
    ) -> Option<()> {
        let component = self.configuration_source.id_component();
        let evidence = format!("observation.{component}-file");
        let configuration = sources.file_resource_id(self.configuration_ordinal);
        graph.observations.push(Observation {
            id: evidence.clone(),
            scan_run_id: format!("run.{component}"),
            subject_id: configuration.clone(),
            method: Method::SyntheticTest,
            observed_at: self.observed_at.clone(),
            rule_id: self.configuration_source.rule().into(),
        });
        for (store, _) in self.targets() {
            let file = sources.file_resource_id(store.ordinal()?);
            graph.relationships.push(Relationship {
                id: format!("dependency.java.{file}"),
                from_id: configuration.clone(),
                to_id: file.clone(),
                relation: Relation::DependsOn,
                confidence: Confidence::Declared,
                observation_ids: vec![evidence.clone(), format!("observation.java.{file}")],
                observed_at: self.observed_at.clone(),
                valid_from: Some(self.observed_at.clone()),
                valid_to: None,
            });
        }
        Some(())
    }
}

impl X509Snapshot {
    pub fn with_java_tls_lineage(mut self, lineage: &FormatLineage) -> Option<Self> {
        if !matches!(self.schema_version, 5 | 9) || self.java_tls_stores.is_some() {
            return None;
        }
        self.java_tls_stores = Some(JavaTlsStores::from_lineage(
            lineage,
            self.recorded_sources()?,
        )?);
        if self.schema_version == 5 {
            self.schema_version = 8;
        }
        self.encode()?;
        Some(self)
    }

    pub fn java_tls_stores(&self) -> Option<&JavaTlsStores> {
        self.java_tls_stores.as_ref()
    }

    /// Two reports from a common trusted capture, one per line.
    pub fn bind_java_tls_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_INPUT_BYTES {
            return None;
        }
        let newline = bytes.iter().position(|&byte| byte == b'\n')?;
        let lineage = FormatLineage::decode(&bytes[..newline])?;
        Self::decode(&bytes[newline + 1..])?.with_java_tls_lineage(&lineage)
    }
}
