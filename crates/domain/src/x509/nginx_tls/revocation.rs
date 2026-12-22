//! Link a recorded CRL check to the NGINX declaration for the checked peer.
use super::{Request, MAX_BYTES};
use crate::{
    formats::lineage::{nginx_tls_workloads, FormatLineage},
    graph::{self, ValidatedGraph, ValidationMode},
    scan_lineage::{reference_page::timestamp_ns, ReferenceReceipt},
    snapshot::DOMAIN,
    wire::{self, Object},
    x509::{tls_crl, X509Snapshot},
};
use serde::{Deserialize, Serialize};

pub use tls_crl::{Binding, Peer};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Workloads {
    Client(nginx_tls_workloads::ClientCrlReview),
    Upstream(nginx_tls_workloads::UpstreamCrlReview),
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    workloads: Workloads,
    #[serde(deserialize_with = "wire::record")]
    proof: X509Snapshot,
}

impl Peer {
    pub fn directive(self) -> &'static str {
        match self {
            Self::Client => "ssl_crl",
            Self::Upstream => "proxy_ssl_crl",
        }
    }
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub nginx: nginx_tls_workloads::Report<'a>,
    pub peer: Peer,
    pub verification_at: String,
    pub path_verified: bool,
    pub crl_links_effective: bool,
    pub runtime_use_unverified: bool,
    pub bindings: Vec<Binding<'a>>,
}

impl Review {
    pub fn new(
        configuration: FormatLineage,
        proof: X509Snapshot,
        request: &Request,
        through: i64,
        receipt: Option<ReferenceReceipt>,
    ) -> Option<Self> {
        let report = proof.revocation_report()?;
        let request =
            request.at_observations(configuration.format().observed_at(), &report.observed_at)?;
        let workloads = match Peer::for_check(&report) {
            Peer::Client => Workloads::Client(nginx_tls_workloads::ClientCrlReview::new(
                configuration,
                &request,
                through,
                receipt,
            )?),
            Peer::Upstream => Workloads::Upstream(nginx_tls_workloads::UpstreamCrlReview::new(
                configuration,
                &request,
                through,
                receipt,
            )?),
        };
        let review = Self {
            schema_version: 1,
            workloads,
            proof,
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

    pub fn report(&self) -> Option<Report<'_>> {
        let revocation = self.proof.revocation_report()?;
        let sources = revocation.recorded_sources?;
        let (nginx, peer) = match &self.workloads {
            Workloads::Client(workloads) => (nginx_tls_workloads::report(workloads)?, Peer::Client),
            Workloads::Upstream(workloads) => {
                (nginx_tls_workloads::report(workloads)?, Peer::Upstream)
            }
        };
        let verified_ns = timestamp_ns(&revocation.observed_at)?;
        let configuration = nginx.files.first()?.ordinal;
        if self.schema_version != 1
            || peer != Peer::for_check(&revocation)
            || self.proof.references().is_some()
            || sources.capture != *nginx.capture
            || timestamp_ns(&nginx.known_at)? < verified_ns
            || self
                .proof
                .recorded_file_ordinals()
                .any(|ordinal| ordinal == configuration)
        {
            return None;
        }
        let bindings = tls_crl::bindings(
            &revocation,
            nginx
                .files
                .iter()
                .skip(1)
                .map(|file| (file.ordinal, file.sample)),
        )?;
        Some(Report {
            crl_links_effective: nginx.configuration_links_effective
                && timestamp_ns(&nginx.effective_at)? >= verified_ns,
            nginx,
            peer,
            verification_at: revocation.observed_at,
            path_verified: revocation.verified,
            runtime_use_unverified: true,
            bindings,
        })
    }

    pub fn graph(&self) -> Option<ValidatedGraph> {
        let report = self.report()?;
        let mut graph = match &self.workloads {
            Workloads::Client(workloads) => workloads.graph()?,
            Workloads::Upstream(workloads) => workloads.graph()?,
        }
        .into_graph();
        tls_crl::append_proof(
            &mut graph,
            &self.proof,
            "nginx-crl-source",
            &report.verification_at,
            report.nginx.observed_at,
            &report.nginx.effective_at,
            report.bindings,
        )?;
        graph::validate(graph, DOMAIN, ValidationMode::Synthetic).ok()
    }
}
