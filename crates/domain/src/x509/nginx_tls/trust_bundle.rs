//! Recorded certificate positions in NGINX trust-bundle declarations.
use super::{Binding, Request, MAX_BYTES};
use crate::{
    formats::lineage::{nginx_tls_workloads, FormatLineage},
    graph::{self, Method, Observation, ValidatedGraph, ValidationMode},
    scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    snapshot::DOMAIN,
    wire::{self, Object},
    x509::{
        instant,
        projection::BUNDLE_RUN,
        workloads::{append_file_membership, recorded_inventory},
        BundlePage, RecordedCertificateSources, X509Snapshot,
    },
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    workloads: nginx_tls_workloads::AuthorityReview,
    #[serde(deserialize_with = "wire::record")]
    inventory: X509Snapshot,
}

#[derive(Serialize)]
pub struct Member {
    #[serde(flatten)]
    pub binding: Binding,
    pub certificate: u8,
    pub in_file: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub nginx: nginx_tls_workloads::Report<'a>,
    pub inventory_observed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_page: Option<BundlePage>,
    pub certificate_links_effective: bool,
    pub runtime_use_unverified: bool,
    pub members: Vec<Member>,
}

impl Review {
    pub fn new(
        configuration: FormatLineage,
        inventory: X509Snapshot,
        request: &Request,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let observed_at = instant(inventory.observed_at())?;
        let request =
            request.at_observations(configuration.format().observed_at(), &observed_at)?;
        let review = Self {
            schema_version: 1,
            workloads: nginx_tls_workloads::AuthorityReview::new(
                configuration,
                &request,
                through,
                receipt,
            )?,
            inventory,
        };
        review.report()?;
        Some(review)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(review): Object<Self> = serde_json::from_slice(bytes).ok()?;
        review.graph()?;
        Some(review)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.graph()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub fn sources(&self) -> Option<&RecordedCertificateSources> {
        self.inventory.recorded_sources()
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if self.schema_version != 1
            || !recorded_inventory(&self.inventory)
            || self.inventory.pkcs12_coverage().is_some()
        {
            return None;
        }
        self.inventory.encode()?;
        let nginx = nginx_tls_workloads::report(&self.workloads)?;
        let sources = self.sources()?;
        let inventory_observed_at = instant(self.inventory.observed_at())?;
        let observed_ns = timestamp_ns(&inventory_observed_at)?;
        if sources.capture != *nginx.capture
            || timestamp_ns(&nginx.known_at)? < observed_ns
            || sources
                .files
                .iter()
                .any(|file| file.ordinal == nginx.files[0].ordinal)
        {
            return None;
        }
        let samples: BTreeMap<_, _> = nginx.files[1..]
            .iter()
            .map(|file| (file.ordinal, file.sample))
            .collect();
        let members: Vec<_> = sources
            .positions()
            .filter_map(|position| {
                Some(Member {
                    binding: Binding::new(position, *samples.get(&position.ordinal)?),
                    certificate: position.certificate,
                    in_file: position.in_file,
                })
            })
            .collect();
        if members.is_empty() {
            return None;
        }
        Some(Report {
            certificate_links_effective: timestamp_ns(&nginx.effective_at)? >= observed_ns,
            nginx,
            inventory_observed_at,
            bundle_page: sources.bundle_page,
            runtime_use_unverified: true,
            members,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = self.workloads.graph()?.into_graph();
        let inventory = self.inventory.project_graph(false)?;
        graph.nodes.extend(inventory.nodes);
        graph.scan_runs.extend(inventory.scan_runs);
        graph.observations.extend(inventory.observations);
        if report.certificate_links_effective {
            let mut observed = BTreeSet::new();
            for member in report.members {
                let file = format!("sample.{:02}", member.binding.sample);
                if observed.insert(member.binding.sample) {
                    graph.observations.push(Observation {
                        id: format!("observation.{file}"),
                        scan_run_id: BUNDLE_RUN.into(),
                        observed_at: report.inventory_observed_at.clone(),
                        subject_id: file.clone(),
                        method: Method::SyntheticTest,
                        rule_id: "x509.file-capture.v1".into(),
                    });
                }
                append_file_membership(
                    &mut graph,
                    BUNDLE_RUN,
                    &report.inventory_observed_at,
                    &file,
                    &member.binding.locator,
                    &member.binding.occurrence,
                    Some(&report.inventory_observed_at),
                );
            }
        }
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}
