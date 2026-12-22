use ds_domain::{
    graph::{Confidence, Node, Relation},
    x509::{VerifiedUsage, X509Snapshot, MAX_ITEMS, MAX_SNAPSHOT_BYTES},
    RunId,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/x509-snapshot-v1.json");

#[test]
fn inventory_review_keeps_partial_files_and_limits_edges_to_recorded_membership() {
    use ds_domain::{
        file_objects::history::Capture,
        scan_lineage::ReferenceReceipt,
        x509::{
            workloads::{Outcome, Review},
            Certificate, CertificateFile, Pkcs12Coverage, Pkcs12FileCoverage,
            RecordedCertificateSources,
        },
    };

    let mut fixture: Value = serde_json::from_slice(FIXTURE).unwrap();
    let observed_at = fixture["observed_at"].as_i64().unwrap();
    let certificates: Vec<Certificate> =
        serde_json::from_value(fixture["certificates"].take()).unwrap();
    let count = u8::try_from(certificates.len()).unwrap();
    let inventory = X509Snapshot::new_partial_pkcs12_inventory(
        observed_at,
        certificates,
        Pkcs12Coverage::Recorded {
            files: [0, 2]
                .into_iter()
                .map(|ordinal| Pkcs12FileCoverage {
                    ordinal,
                    unread_encrypted_safes: std::num::NonZeroU16::MIN,
                })
                .collect(),
        },
        Some(RecordedCertificateSources {
            bundle_page: None,
            capture: Capture {
                sequence: 17,
                completed_at: "2025-01-01T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 7,
                candidates: 3,
            },
            files: vec![
                CertificateFile {
                    ordinal: 0,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: 1,
                    certificates: (1..count).collect(),
                },
                CertificateFile {
                    ordinal: 2,
                    certificates: vec![],
                },
            ],
        }),
    )
    .unwrap();
    let ns = observed_at * 1_000_000_000;
    let declarations = [7, 8, 9]
        .into_iter()
        .enumerate()
        .map(|(ordinal, workload)| {
            serde_json::from_value(json!({
                "occurrence":ordinal, "workload":workload, "observed_ns":ns, "valid_from_ns":ns,
            }))
            .unwrap()
        })
        .collect();
    let review = Review::new(
        inventory,
        None,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations,
        }),
    )
    .unwrap();
    let review = Review::decode(&review.encode().unwrap()).unwrap();
    let report = review.report().unwrap();
    assert!(matches!(report.outcome, Outcome::Inventory));
    assert_eq!(report.workloads, [7, 8]);
    assert_eq!(
        report.files[0].unread_encrypted_safes,
        Some(std::num::NonZeroU16::MIN)
    );
    assert_eq!(report.files[0].inventory_members.as_ref().unwrap().len(), 1);
    assert!(report.files[0].path_members.is_empty());
    assert!(report.files[2]
        .inventory_members
        .as_ref()
        .unwrap()
        .is_empty());
    assert_eq!(report.files[2].declarations.active.len(), 1);
    let graph = review.graph().unwrap();
    let graph = graph.graph();
    assert!(graph
        .relationships
        .iter()
        .all(|edge| edge.relation != Relation::SignedBy));
    assert_eq!(
        graph
            .relationships
            .iter()
            .filter(|edge| edge.id.starts_with("membership."))
            .count(),
        usize::from(count),
    );
    assert!(!graph.nodes.iter().any(|node| node.id() == "workload.17.9"));
}

#[test]
fn certificate_workload_comparison_keeps_all_explicit_pairs() {
    use ds_domain::{
        file_objects::history::Capture,
        scan_lineage::{ReferenceReceipt, MAX_REFERENCES},
        x509::{
            comparison::Comparison as Certificates,
            workloads::{
                comparison::{Alignment, Comparison, Outcome, WorkloadPair},
                Review,
            },
            CertificateFile, RecordedCertificateSources,
        },
    };

    let certificates =
        Certificates::decode(include_bytes!("../../../fixtures/x509-comparison-v1.json")).unwrap();
    let sources = [0, 1].map(|side| RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence: 17 + side as i64,
            completed_at: ["2026-02-28T00:00:00Z", "2026-03-01T00:00:00Z"][side].into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 1,
        },
        files: vec![CertificateFile {
            ordinal: 0,
            certificates: (0..(3 + side as u8)).collect(),
        }],
    });
    let count = MAX_REFERENCES as u16;
    let [earlier, later] = [0, 1].map(|side| {
        let proof = X509Snapshot::decode(&certificates.captures()[side].encode().unwrap())
            .unwrap()
            .with_verified_path(vec![side, 1 - side], false)
            .unwrap()
            .with_recorded_sources(sources[side].clone())
            .unwrap();
        let at = proof.observed_at() * 1_000_000_000;
        let first = 1 + side as u16 * count;
        let declarations = (first..first + count)
            .map(|workload| {
                serde_json::from_value(
                    json!({"workload":workload,"occurrence":0,"observed_ns":at,"valid_from_ns":at}),
                )
                .unwrap()
            })
            .collect();
        Review::new(
            proof,
            None,
            1,
            Some(ReferenceReceipt {
                sequence: 1,
                declarations,
            }),
        )
        .unwrap()
    });
    let compared = Comparison::new(
        certificates.with_recorded_sources(sources).unwrap(),
        earlier,
        later,
        Alignment {
            workloads: (1..=count)
                .rev()
                .map(|earlier| WorkloadPair {
                    earlier,
                    later: earlier + count,
                })
                .collect(),
        },
    )
    .unwrap();
    let reopened = Comparison::decode(&compared.encode().unwrap()).unwrap();
    assert_eq!(compared, reopened);
    let report = reopened.report().unwrap();
    assert_eq!(report.workloads.len(), MAX_REFERENCES);
    for (index, row) in report.workloads.iter().enumerate() {
        assert!(row.outcome == Outcome::Compared);
        assert_eq!(row.earlier.as_ref().unwrap().workload as usize, index + 1);
        assert_eq!(
            row.later.as_ref().unwrap().workload as usize,
            index + 1 + MAX_REFERENCES
        );
        assert_eq!(row.certificates.as_ref().unwrap().identical, [[1, 0]]);
    }
}

#[test]
fn recorded_workload_review_replays_all_declared_consumers_of_one_bundle() {
    use ds_domain::{
        file_objects::history::Capture,
        scan_lineage::{ReferenceReceipt, MAX_REFERENCES},
        x509::{workloads::Review, CertificateFile, RecordedCertificateSources},
    };

    let proof = X509Snapshot::decode(FIXTURE)
        .unwrap()
        .with_verified_path(vec![0, 1], false)
        .unwrap()
        .with_recorded_sources(RecordedCertificateSources {
            bundle_page: None,
            capture: Capture {
                sequence: 17,
                completed_at: "2026-02-28T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 1,
            },
            files: vec![CertificateFile {
                ordinal: 0,
                certificates: vec![0, 1],
            }],
        })
        .unwrap();
    let at = proof.observed_at() * 1_000_000_000;
    let declarations = (1..=MAX_REFERENCES)
        .map(|workload| {
            serde_json::from_value(json!({
                "workload": workload, "occurrence": 0, "observed_ns": at, "valid_from_ns": at,
            }))
            .unwrap()
        })
        .collect();
    let review = Review::new(
        proof,
        None,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations,
        }),
    )
    .unwrap();
    let bytes = review.encode().unwrap();
    assert!(bytes.len() > MAX_SNAPSHOT_BYTES);
    let replay = Review::decode(&bytes).unwrap();
    assert_eq!(replay.report().unwrap().workloads.len(), MAX_REFERENCES);
    let graph = replay.graph().unwrap();
    let references: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|edge| edge.relation == Relation::References)
        .collect();
    assert_eq!(references.len(), MAX_REFERENCES);
    assert!(references
        .iter()
        .all(|edge| edge.to_id == "file.17.occ.00000" && edge.confidence == Confidence::Declared));
}

#[test]
fn inventory_comparison_refuses_a_revocation_diagnosis_as_an_endpoint() {
    use ds_domain::x509::{comparison::Comparison, CrlCheck, RevocationEvidence};

    let earlier = || X509Snapshot::decode(FIXTURE).unwrap();
    let mut later: Value = serde_json::from_slice(FIXTURE).unwrap();
    let at = later["observed_at"].as_i64().unwrap() + 1;
    later["observed_at"] = json!(at);
    let later = || X509Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
    let pairs = vec![[0, 0], [1, 1]];
    assert!(Comparison::new(earlier(), later(), pairs.clone(), pairs.clone()).is_some());
    let revoked = later()
        .with_revocation_evidence(RevocationEvidence {
            path: vec![0, 1],
            usage: None,
            checks: vec![CrlCheck {
                certificate: 0,
                issuer: 1,
                list: 0,
                this_update: at - 5,
                next_update: at + 5,
                revoked_at: Some(at - 10),
            }],
        })
        .unwrap();
    assert!(Comparison::new(earlier(), revoked, pairs.clone(), pairs).is_none());
}

#[test]
fn comparison_keeps_certificate_identity_separate_from_public_key_reuse() {
    use ds_domain::x509::comparison::Comparison;
    let bytes = include_bytes!("../../../fixtures/x509-comparison-v1.json");
    let comparison = Comparison::decode(bytes).unwrap();
    assert!(Comparison::decode_stored(bytes).is_none());
    assert_eq!(
        Comparison::decode_stored(&comparison.encode().unwrap()).as_ref(),
        Some(&comparison)
    );
    let view = comparison.view();
    assert_eq!(view.key_groups.len(), 4);
    assert_eq!(view.key_groups[0].earlier, [0]);
    assert_eq!(view.key_groups[0].later, [1, 2]);
    assert!(view.key_groups[0].identical_certificates.is_empty());
    assert_eq!(view.key_groups[1].identical_certificates, [[1, 0]]);
    assert!(view.key_groups[1].earlier_only.is_empty());
    assert!(view.key_groups[2].later.is_empty());
    assert!(view.key_groups[3].earlier.is_empty());
    let graph = comparison.graph().unwrap();
    assert!(graph.has_incomplete_coverage());
    assert_eq!(graph.graph().scan_runs.len(), 2);
    for (occurrence, expected) in [
        ("occurrence.earlier.1", "version.earlier.1"),
        ("occurrence.later.0", "version.earlier.1"),
        ("occurrence.later.1", "version.later.1"),
    ] {
        assert!(matches!(
            graph.node(occurrence),
            Some(Node::Occurrence { version_id: Some(version), .. }) if version == expected
        ));
    }
    let users = graph
        .graph()
        .relationships
        .iter()
        .filter(|relation| {
            relation.relation == Relation::DependsOn && relation.to_id == "key-version.0"
        })
        .map(|relation| relation.from_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        users,
        ["version.earlier.0", "version.later.1", "version.later.2"]
    );

    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    for (path, value) in [
        (
            "/later/observed_at",
            fixture["earlier"]["observed_at"].clone(),
        ),
        ("/matching_keys", json!([[0, 2], [1, 0]])),
        ("/matching_keys", json!([[0, 1], [1, 1]])),
        ("/matching_keys", json!([[1, 0], [0, 1]])),
        ("/identical_certificates", json!([[0, 1], [1, 0]])),
        ("/identical_certificates", json!([[1, 1]])),
        ("/identical_certificates", json!([[1, 99]])),
        ("/later/certificates/0/key_algorithm", json!("rsa")),
        ("/later/certificates/0/not_after", json!(1893455999_i64)),
    ] {
        let mut bad = fixture.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            Comparison::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut bad = fixture;
    bad["earlier"]["references"] = json!({"stores":[[1,0]],"deployments":[]});
    assert!(Comparison::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
}

#[test]
fn portable_reports_preserve_candidate_declared_and_verified_evidence() {
    let snapshot = || X509Snapshot::decode(FIXTURE).unwrap();
    assert!(X509Snapshot::decode_stored(FIXTURE).is_none());
    let candidate = snapshot();
    let context = snapshot()
        .with_references(vec![(7, 1)], vec![(3, 0)])
        .unwrap();
    let verified = snapshot().with_verified_path(vec![0, 1], true).unwrap();
    for (report, relations, confidence) in [
        (candidate, 1, Confidence::Inferred),
        (context, 3, Confidence::Inferred),
        (verified, 1, Confidence::Confirmed),
    ] {
        let bytes = report.encode().unwrap();
        let saved = X509Snapshot::decode_stored(&bytes).unwrap();
        assert_eq!(saved, report);
        let graph = saved.graph().unwrap();
        assert!(graph.has_incomplete_coverage());
        assert_eq!(graph.graph().relationships.len(), relations);
        assert_eq!(graph.graph().relationships[0].relation, Relation::SignedBy);
        assert_eq!(graph.graph().relationships[0].confidence, confidence);
        assert!(
            matches!(graph.node("version.0"), Some(Node::Version { valid_to: Some(end), .. }) if end == "2030-01-01T00:00:01Z")
        );
        let summary = X509Snapshot::stored_summary(&RunId::parse("run").unwrap(), &bytes).unwrap();
        assert_eq!(summary.certificates, 2);
        assert_eq!(summary.candidate_signatures, 1);
        if relations == 3 {
            assert_eq!(summary.declared_references, 2);
            assert_eq!(
                graph.graph().relationships[2].confidence,
                Confidence::Declared
            );
        }
        if confidence == Confidence::Confirmed {
            assert_eq!(summary.verified_path_length, Some(2));
            assert!(summary.revocation_checked);
            assert!(graph
                .graph()
                .observations
                .iter()
                .any(|o| o.rule_id == "x509.server-path.crl.v1"));
        }
    }
}

#[test]
fn snapshot_refuses_impossible_claims_and_payload_fields() {
    let original: Value = serde_json::from_slice(FIXTURE).unwrap();
    for (path, value) in [
        ("/schema_version", json!(2)),
        ("/observed_at", json!(0)),
        ("/certificates/0/window", json!("expired")),
        ("/certificates/0/not_after", json!(i64::MAX)),
        ("/certificates/0/not_before", json!(1900000000)),
        ("/certificates/0/matching_signers", json!([0, 1])),
        ("/certificates/0/matching_signers", json!([1, 1])),
        ("/certificates/0/identical_spki", json!([1])),
        ("/certificates/0/alternative_names", json!(129)),
        (
            "/certificates/0/extended_usage",
            json!([false, true, false, false, false, false, false, 0]),
        ),
        ("/certificates/0", json!([])),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            X509Snapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut raw = original.clone();
    raw["certificates"][0]["subject"] = json!("SYNTHETIC-CANARY");
    assert!(X509Snapshot::decode(&serde_json::to_vec(&raw).unwrap()).is_none());
    let snapshot = || X509Snapshot::decode(FIXTURE).unwrap();
    assert!(snapshot()
        .with_references(vec![(1, 0), (1, 0)], vec![])
        .is_none());
    assert!(snapshot().with_references(vec![], vec![(1, 2)]).is_none());
    for path in [vec![0], vec![0, 0], vec![0, 2], vec![1, 0]] {
        assert!(snapshot().with_verified_path(path, false).is_none());
    }
    assert!(snapshot()
        .with_verified_path(vec![0, 1], false)
        .unwrap()
        .with_references(vec![(1, 0)], vec![])
        .is_none());
    assert!(X509Snapshot::decode(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]).is_none());

    let mut dense = original.clone();
    dense["certificates"] = json!((0..MAX_ITEMS)
        .map(|i| {
            let peers: Vec<_> = (0..MAX_ITEMS).filter(|&j| j != i).collect();
            let mut certificate = original["certificates"][0].clone();
            certificate["matching_signers"] = json!(peers);
            certificate["identical_spki"] = json!(peers);
            certificate
        })
        .collect::<Vec<_>>());
    let dense = X509Snapshot::decode(&serde_json::to_vec(&dense).unwrap())
        .unwrap()
        .with_references((1..=64).map(|slot| (slot, 11)).collect(), vec![])
        .unwrap();
    let bytes = dense.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(X509Snapshot::decode_stored(&bytes), Some(dense));
}

#[test]
fn client_path_has_a_distinct_evidence_rule_and_refuses_inconsistent_usage() {
    const CLIENT: &[u8] = include_bytes!("../../../fixtures/x509-client-uri-snapshot-v2.json");
    let report = X509Snapshot::decode(CLIENT).unwrap();
    assert_eq!(
        report.verified_path().unwrap().usage,
        Some(VerifiedUsage::TlsClientUri)
    );
    let graph = report.graph().unwrap();
    assert_eq!(
        graph.graph().relationships[0].confidence,
        Confidence::Confirmed
    );
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|o| o.rule_id == "x509.client-uri-path.crl.v1"));
    let canonical = report.encode().unwrap();
    assert_eq!(X509Snapshot::decode_stored(&canonical), Some(report));
    let summary =
        X509Snapshot::stored_summary(&RunId::parse("client").unwrap(), &canonical).unwrap();
    assert_eq!(summary.verified_usage, Some(VerifiedUsage::TlsClientUri));
    assert!(summary.revocation_checked);

    let original: Value = serde_json::from_slice(CLIENT).unwrap();
    for (path, value) in [
        ("/schema_version", json!(1)),
        ("/verified_path/usage", Value::Null),
        ("/verified_path/usage", json!("tls_server")),
        ("/certificates/0/ca", json!(true)),
        ("/certificates/0/alternative_names", json!(0)),
        ("/certificates/0/extended_usage", Value::Null),
        ("/certificates/0/extended_usage/client_auth", json!(false)),
        ("/certificates/1/key_usage_bits", json!(32)),
        (
            "/certificates/1/extended_usage",
            original["certificates"][0]["extended_usage"].clone(),
        ),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            X509Snapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut missing = original;
    missing["verified_path"]
        .as_object_mut()
        .unwrap()
        .remove("usage");
    assert!(X509Snapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
    missing["verified_path"]["usage"] = json!("tls_client_uri");
    missing["verified_path"]["client_uri"] = json!("spiffe://canary.invalid/test");
    assert!(X509Snapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
}

#[test]
fn verified_context_preserves_declared_edges_and_requires_both_evidence_types() {
    const COMBINED: &[u8] = include_bytes!("../../../fixtures/x509-verified-references-v3.json");
    let report = X509Snapshot::decode(COMBINED).unwrap();
    let graph = report.graph().unwrap();
    let observed: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .map(|r| {
            (
                r.from_id.as_str(),
                r.to_id.as_str(),
                r.relation,
                r.confidence,
            )
        })
        .collect();
    assert_eq!(
        observed,
        [
            (
                "deployment.7",
                "version.0",
                Relation::References,
                Confidence::Declared
            ),
            (
                "deployment.8",
                "version.2",
                Relation::References,
                Confidence::Declared
            ),
            (
                "store.7",
                "version.1",
                Relation::References,
                Confidence::Declared
            ),
            (
                "version.0",
                "version.1",
                Relation::SignedBy,
                Confidence::Confirmed
            ),
        ]
    );
    assert!(graph.has_incomplete_coverage());
    let canonical = report.encode().unwrap();
    assert_eq!(X509Snapshot::decode_stored(&canonical), Some(report));
    assert!(X509Snapshot::decode_stored(&canonical)
        .unwrap()
        .with_references(vec![(1, 0)], vec![])
        .is_none());
    assert!(X509Snapshot::decode_stored(&canonical)
        .unwrap()
        .with_verified_path(vec![0, 1], false)
        .is_none());
    let original: Value = serde_json::from_slice(COMBINED).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/schema_version", json!(2)),
        ("/references", json!([[[7, 1]], [[7, 0]]])),
        ("/references", json!({"stores":[],"deployments":[]})),
        ("/references/stores", json!([[7, 3]])),
        ("/references/deployments", json!([[7, 0], [7, 0]])),
        ("/verified_path/path", json!([0, 2])),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        assert!(
            X509Snapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{field}"
        );
    }
    for field in ["references", "verified_path"] {
        let mut bad = original.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(
            X509Snapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut bad = original;
    bad["references"]["workload_name"] = json!("synthetic-canary");
    assert!(X509Snapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
}
