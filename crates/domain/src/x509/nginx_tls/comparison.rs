//! Compare an explicitly paired NGINX certificate declaration across captures.
pub mod storage;
use super::{Binding, Report as CertificateReport, Request as ReviewRequest, Review};
use crate::{
    file_objects::history::Capture,
    formats::lineage::nginx_tls_files::Scope,
    scan_lineage::{
        reference_page::{timestamp_ns, ReferenceSummary},
        workload_alignment::{Alignment, MAX_BYTES as MAX_ALIGNMENT_BYTES},
    },
    wire::{self, Object},
    x509::{
        comparison::{Comparison as Certificates, MAX_BYTES as MAX_CERTIFICATES_BYTES},
        tls_configuration::key_declaration_changes,
        DeclaredTlsKeyFile, TlsKeyDeclarationChange, VerifiedUsage,
    },
    RunId,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::x509::comparison::LeafMatch;

pub const MAX_BYTES: usize = MAX_CERTIFICATES_BYTES + 2 * super::MAX_BYTES + MAX_REQUEST_BYTES;
pub const MAX_REQUEST_BYTES: usize = MAX_ALIGNMENT_BYTES + 2 * super::MAX_REQUEST_BYTES + 256;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Pairing {
    earlier: u16,
    later: u16,
    #[serde(deserialize_with = "wire::record")]
    alignment: Alignment,
}

impl Pairing {
    fn valid(&self) -> bool {
        fn valid_position(position: u16) -> bool {
            (1..=crate::scan_lineage::MAX_REFERENCES).contains(&usize::from(position))
        }
        valid_position(self.earlier) && valid_position(self.later) && self.alignment.valid_pairs()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndpointRequest {
    #[serde(deserialize_with = "read_id", serialize_with = "write_id")]
    pub configuration: RunId,
    #[serde(deserialize_with = "wire::record")]
    pub review: ReviewRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    schema_version: u8,
    #[serde(deserialize_with = "read_id", serialize_with = "write_id")]
    pub certificates: RunId,
    #[serde(deserialize_with = "wire::record")]
    pub earlier: EndpointRequest,
    #[serde(deserialize_with = "wire::record")]
    pub later: EndpointRequest,
    #[serde(deserialize_with = "wire::record")]
    pub pairing: Pairing,
}

fn read_id<'de, D: Deserializer<'de>>(d: D) -> Result<RunId, D::Error> {
    let id = String::deserialize(d)?;
    RunId::parse(&id).ok_or_else(|| serde::de::Error::custom("invalid run ID"))
}

fn write_id<S: Serializer>(id: &RunId, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(id.as_str())
}

impl Request {
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REQUEST_BYTES {
            return None;
        }
        let Object(mut request): Object<Self> = serde_json::from_slice(bytes).ok()?;
        request.pairing.alignment.sort();
        request.valid().then_some(request)
    }

    fn valid(&self) -> bool {
        self.schema_version == 1
            && self.earlier.configuration != self.later.configuration
            && self.earlier.review.valid()
            && self.later.review.valid()
            && self.earlier.review.certificate_report() != self.later.review.certificate_report()
            && self.pairing.valid()
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    schema_version: u8,
    #[serde(deserialize_with = "wire::record")]
    certificates: Certificates,
    #[serde(deserialize_with = "wire::record")]
    earlier: Review,
    #[serde(deserialize_with = "wire::record")]
    later: Review,
    #[serde(deserialize_with = "wire::record")]
    pairing: Pairing,
}

#[derive(Clone, Copy, Serialize)]
pub struct Workload {
    pub workload: u16,
    pub configuration: bool,
    pub certificate_file: bool,
}

#[derive(Serialize)]
pub struct WorkloadPair {
    pub earlier: Workload,
    pub later: Workload,
}

#[derive(Serialize)]
pub struct Endpoint<'a> {
    pub capture: &'a Capture,
    pub scope: Scope,
    pub block: u16,
    pub declaration: u16,
    pub configuration_ordinal: u32,
    pub certificate_ordinal: u32,
    pub certificate_locator: String,
    pub leaf_version: String,
    pub configuration_at: &'a str,
    pub verification_at: String,
    pub effective_at: String,
    pub known_at: String,
    pub references_through: i64,
    pub reference_coverage: ReferenceSummary,
    pub has_includes: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub declared_key_files: Vec<DeclaredTlsKeyFile<Scope>>,
    pub unpaired_workloads: Vec<Workload>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    pub earlier: Endpoint<'a>,
    pub later: Endpoint<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified_usage: Option<VerifiedUsage>,
    pub leaf_match: LeafMatch,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub key_declaration_changes: Vec<TlsKeyDeclarationChange>,
    pub aligned_workloads: Vec<WorkloadPair>,
    pub runtime_use_unverified: bool,
}

fn schema_for_usage(usage: Option<VerifiedUsage>) -> u8 {
    match usage {
        None => 1,
        Some(VerifiedUsage::TlsClientUri) => 2,
    }
}

impl Comparison {
    pub fn new(
        certificates: Certificates,
        earlier: Review,
        later: Review,
        mut pairing: Pairing,
    ) -> Option<Self> {
        pairing.alignment.sort();
        let comparison = Self {
            schema_version: schema_for_usage(earlier.proof.verified_path()?.usage),
            certificates,
            earlier,
            later,
            pairing,
        };
        comparison.validate()?;
        Some(comparison)
    }

    pub fn from_records(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let mut lines = bytes.splitn(4, |&byte| byte == b'\n');
        let certificates = Certificates::decode(lines.next()?)?;
        let earlier = Review::decode(lines.next()?)?;
        let later = Review::decode(lines.next()?)?;
        let pairing = lines.next()?;
        if pairing.len() > MAX_ALIGNMENT_BYTES + 128 {
            return None;
        }
        let Object(pairing): Object<Pairing> = serde_json::from_slice(pairing).ok()?;
        Self::new(certificates, earlier, later, pairing)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_BYTES {
            return None;
        }
        let Object(comparison): Object<Self> = serde_json::from_slice(bytes).ok()?;
        comparison.validate()?;
        Some(comparison)
    }

    pub fn encode(&self) -> Option<Vec<u8>> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).ok()?;
        (bytes.len() <= MAX_BYTES).then_some(bytes)
    }

    pub(in crate::x509) fn validate(&self) -> Option<()> {
        self.report()?;
        self.earlier.graph()?;
        self.later.graph()?;
        Some(())
    }

    pub fn report(&self) -> Option<Report<'_>> {
        if !self.pairing.valid() {
            return None;
        }
        let earlier = self.earlier.report()?;
        let later = self.later.report()?;
        let verified_usage = earlier.verified_path.usage;
        if self.schema_version != schema_for_usage(verified_usage)
            || verified_usage != later.verified_path.usage
            || timestamp_ns(&earlier.nginx.effective_at)? > timestamp_ns(&later.nginx.effective_at)?
            || timestamp_ns(&earlier.nginx.known_at)? > timestamp_ns(&later.nginx.known_at)?
        {
            return None;
        }
        let leaf_match = self.certificates.recorded_leaf_match(
            [&self.earlier.proof, &self.later.proof],
            [
                *earlier.verified_path.path.first()?,
                *later.verified_path.path.first()?,
            ],
        )?;
        let (mut earlier, mut left) = endpoint(earlier, self.pairing.earlier)?;
        let (mut later, mut right) = endpoint(later, self.pairing.later)?;
        let aligned_workloads = self
            .pairing
            .alignment
            .workloads
            .iter()
            .map(|pair| {
                Some(WorkloadPair {
                    earlier: left.remove(&pair.earlier)?,
                    later: right.remove(&pair.later)?,
                })
            })
            .collect::<Option<_>>()?;
        earlier.unpaired_workloads.extend(left.into_values());
        later.unpaired_workloads.extend(right.into_values());
        let key_declaration_changes = key_declaration_changes(
            (&earlier.declared_key_files, earlier.certificate_ordinal),
            (&later.declared_key_files, later.certificate_ordinal),
        );
        Some(Report {
            earlier,
            later,
            verified_usage,
            leaf_match,
            key_declaration_changes,
            aligned_workloads,
            runtime_use_unverified: true,
        })
    }
}

fn endpoint(
    report: CertificateReport<'_>,
    declaration: u16,
) -> Option<(Endpoint<'_>, BTreeMap<u16, Workload>)> {
    if !report.nginx.configuration_links_effective || !report.certificate_links_effective {
        return None;
    }
    let (certificate, setting) = report.nginx.files.iter().find_map(|file| {
        let setting = file
            .settings
            .iter()
            .find(|setting| setting.declaration == declaration)?;
        Some((file, setting))
    })?;
    let Binding { locator, .. } = report
        .bindings
        .into_iter()
        .find(|binding| binding.sample == certificate.sample)?;
    let configuration = report.nginx.files.first()?;
    let configured: BTreeSet<_> = configuration
        .declarations
        .active
        .iter()
        .map(|item| item.workload())
        .collect();
    let direct: BTreeSet<_> = certificate
        .declarations
        .active
        .iter()
        .map(|item| item.workload())
        .collect();
    let workloads = configured
        .union(&direct)
        .map(|&workload| {
            (
                workload,
                Workload {
                    workload,
                    configuration: configured.contains(&workload),
                    certificate_file: direct.contains(&workload),
                },
            )
        })
        .collect();
    Some((
        Endpoint {
            capture: report.nginx.capture,
            scope: setting.scope,
            block: setting.block,
            declaration,
            configuration_ordinal: configuration.ordinal,
            certificate_ordinal: certificate.ordinal,
            certificate_locator: locator,
            leaf_version: report.leaf_version,
            configuration_at: report.nginx.observed_at,
            verification_at: report.verification_at,
            effective_at: report.nginx.effective_at,
            known_at: report.nginx.known_at,
            references_through: report.nginx.references_through,
            reference_coverage: report.nginx.reference_coverage,
            has_includes: report.nginx.has_includes,
            declared_key_files: report
                .declared_key_files
                .into_iter()
                .filter(|file| file.block == Some(setting.block))
                .collect(),
            unpaired_workloads: Vec::new(),
        },
        workloads,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        formats::{
            lineage::{
                nginx_tls_files::{Declaration as Setting, NginxTlsFiles, Role},
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::{sort_references, Declaration, ReferenceReceipt},
        x509::{instant, CertificateFile, RecordedCertificateSources, X509Snapshot},
    };

    fn certificates() -> Certificates {
        Certificates::decode(include_bytes!(
            "../../../../../fixtures/x509-comparison-v1.json"
        ))
        .unwrap()
    }

    fn review(
        certificate: &X509Snapshot,
        later: bool,
        early: bool,
    ) -> (Review, RecordedCertificateSources) {
        let captured = instant(certificate.observed_at() - 3).unwrap();
        let configured = instant(certificate.observed_at() - 2).unwrap();
        let (sequence, fragment, leaf, anchor, other, block, receipt): (
            _,
            u32,
            u32,
            u32,
            u32,
            u16,
            _,
        ) = if later {
            (9, 3, 2, 1, 0, 11, 5)
        } else {
            (7, 0, 1, 2, 3, 2, 3)
        };
        let capture = Capture {
            sequence,
            completed_at: captured.clone(),
            complete: true,
            profile_registry_version: 5,
            candidates: 5,
        };
        let files = if later {
            vec![
                CertificateFile {
                    ordinal: anchor,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: leaf,
                    certificates: vec![1, 2, 3],
                },
            ]
        } else {
            vec![
                CertificateFile {
                    ordinal: leaf,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: anchor,
                    certificates: vec![1, 2],
                },
            ]
        };
        let sources = RecordedCertificateSources {
            bundle_page: None,
            capture: capture.clone(),
            files,
        };
        let proof = X509Snapshot::decode(&certificate.encode().unwrap())
            .unwrap()
            .with_verified_path(if later { vec![1, 0] } else { vec![0, 1] }, false)
            .unwrap()
            .with_recorded_sources(sources.clone())
            .unwrap();
        let format = FormatSnapshot::with_credential_values(
            &configured,
            vec![
                (
                    Format::NginxTlsConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::CertificatePem, Default::default()),
                (Format::CertificatePem, Default::default()),
                (Format::Pkcs8PrivateKeyPem, Default::default()),
            ],
            None,
        )
        .unwrap();
        let declarations = [
            (
                block,
                Role::Certificate,
                FileReference::Selected { occurrence: 1 },
            ),
            (
                block + 1,
                Role::Certificate,
                FileReference::Selected { occurrence: 1 },
            ),
            (
                block + 2,
                Role::Certificate,
                FileReference::Selected { occurrence: 2 },
            ),
            (
                if later { block } else { block + 1 },
                Role::PrivateKey,
                FileReference::Selected {
                    occurrence: if later { 3 } else { 1 },
                },
            ),
            (block, Role::KeyPassphraseFile, FileReference::Deferred {}),
        ]
        .map(|(block, role, file)| Setting {
            scope: Scope::Server,
            block: Some(block),
            role,
            file,
        })
        .into();
        let configuration = FormatLineage::from_nginx_tls_files(
            format,
            NginxTlsFiles {
                has_includes: false,
                declarations,
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture,
            ordinals: vec![fragment, leaf, other, 4],
        })
        .unwrap();
        let ns = timestamp_ns(&captured).unwrap();
        let rows = if later {
            [(20, leaf), (42, fragment), (99, other)]
        } else {
            [(11, leaf), (11, fragment), (42, leaf)]
        };
        let mut declarations = rows
            .map(|(workload, ordinal)| {
                Declaration::at_capture(workload, u16::try_from(ordinal).unwrap(), ns).unwrap()
            })
            .to_vec();
        sort_references(&mut declarations);
        let value = serde_json::json!({"schema_version":1,"certificate_report":"synthetic-proof","effective_at":early.then_some(configured)});
        let request = ReviewRequest::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
        let review = Review::new(
            configuration,
            proof,
            &request,
            receipt,
            Some(ReferenceReceipt {
                sequence: receipt,
                declarations,
            }),
        )
        .unwrap();
        (review, sources)
    }

    fn records(earlier: u16, later: u16, right: u16, premature: bool) -> Vec<u8> {
        let certificates = certificates();
        let [a, b] = certificates.captures();
        let (left, first) = review(a, false, false);
        let (right_review, second) = review(b, true, premature);
        let certificate_pair = certificates.with_recorded_sources([first, second]).unwrap();
        let alignment = serde_json::json!({"earlier":earlier,"later":later,"alignment":{"workloads":[{"earlier":11,"later":right}]}});
        [
            certificate_pair.encode().unwrap(),
            left.encode().unwrap(),
            right_review.encode().unwrap(),
            serde_json::to_vec(&alignment).unwrap(),
        ]
        .join(&b'\n')
    }

    #[test]
    fn pairs_selected_declarations_and_keeps_workload_roles_capture_local() {
        let comparison = Comparison::from_records(&records(2, 1, 20, false)).unwrap();
        let portable = Comparison::decode(&comparison.encode().unwrap()).unwrap();
        let report = portable.report().unwrap();
        assert!(matches!(report.leaf_match, LeafMatch::SamePublicKey));
        assert_eq!((report.earlier.block, report.later.block), (3, 11));
        assert_eq!(
            (
                report.earlier.certificate_ordinal,
                report.later.certificate_ordinal
            ),
            (1, 2)
        );
        assert_eq!(
            (
                report.earlier.references_through,
                report.later.references_through
            ),
            (3, 5)
        );
        let aligned = &report.aligned_workloads[0];
        assert!(aligned.earlier.configuration && aligned.earlier.certificate_file);
        assert!(!aligned.later.configuration && aligned.later.certificate_file);
        assert_eq!(report.earlier.unpaired_workloads[0].workload, 42);
        assert_eq!(report.later.unpaired_workloads[0].workload, 42);
        assert_eq!(report.later.unpaired_workloads.len(), 1);
        assert_eq!(report.earlier.declared_key_files.len(), 1);
        assert_eq!(report.later.declared_key_files.len(), 2);
        let changes = serde_json::to_value(report.key_declaration_changes).unwrap();
        assert_eq!(changes[0]["role"], "private_key");
        assert_eq!(changes[0]["earlier"]["in_certificate_file"], 1);
        assert_eq!(changes[0]["later"]["in_separate_files"], 1);
        assert_eq!(changes[1]["role"], "key_passphrase_file");
        assert_eq!(changes[1]["earlier"]["deferred"], 0);
        assert_eq!(changes[1]["later"]["deferred"], 1);
        for invalid in [
            records(3, 1, 20, false),
            records(1, 3, 20, false),
            records(2, 1, 99, false),
            records(2, 1, 20, true),
        ] {
            assert!(Comparison::from_records(&invalid).is_none());
        }
        let mut wire = serde_json::to_value(&portable).unwrap();
        wire["certificates"]["later"]["recorded_sources"]["files"][1]["ordinal"] =
            serde_json::json!(0);
        assert!(Comparison::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
    }
}
