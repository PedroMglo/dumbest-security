use ds_domain::{
    formats::{
        comparison::ComparisonSnapshot, CredentialPattern, CredentialPatterns, CredentialValueKind,
        Format, FormatEvidence, FormatSnapshot, FormatTreeCoverage, FormatTreeSkips,
        MAX_SNAPSHOT_BYTES, RULE_VERSION,
    },
    graph::{Method, Node, SourceType},
    snapshot::Profile,
    RunId, PROFILE_REGISTRY_VERSION,
};
use serde_json::{json, Value};

#[test]
fn java_tls_certificate_binding_preserves_the_configuration_source() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::lineage::{
            java_tls_files::JavaTlsFiles, FileReference, FormatLineage, RecordedFormatSources,
        },
        x509::{
            CertificateFile, Pkcs12Coverage, Pkcs12FileCoverage, RecordedCertificateSources,
            X509Snapshot,
        },
    };

    let at = "2026-03-01T00:00:00Z";
    let capture = Capture {
        sequence: 17,
        completed_at: at.into(),
        complete: true,
        profile_registry_version: 4,
        candidates: 2,
    };
    for (format, store_format, source_rule) in [
        (
            Format::JavaTlsArguments,
            Format::JksKeystore,
            "synthetic.java-launcher-source.v1",
        ),
        (
            Format::JavaTlsProperties,
            Format::JksKeystore,
            "synthetic.java-properties-source.v1",
        ),
        (
            Format::JavaTlsProperties,
            Format::Pkcs12Der,
            "synthetic.java-properties-source.v1",
        ),
    ] {
        let lineage = FormatLineage::from_java_tls_files(
            FormatSnapshot::with_credential_values(
                at,
                vec![
                    (format, Default::default()),
                    (store_format, Default::default()),
                ],
                None,
            )
            .unwrap(),
            JavaTlsFiles {
                key_store: Some(FileReference::Selected { occurrence: 1 }),
                trust_store: Some(FileReference::Selected { occurrence: 1 }),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: capture.clone(),
            ordinals: vec![0, 1],
        })
        .unwrap();
        let inventory =
            X509Snapshot::decode(include_bytes!("../../../fixtures/x509-snapshot-v1.json"))
                .unwrap()
                .with_recorded_sources(RecordedCertificateSources {
                    bundle_page: None,
                    capture: capture.clone(),
                    files: vec![CertificateFile {
                        ordinal: 1,
                        certificates: vec![0, 1],
                    }],
                })
                .unwrap();
        let wire = [lineage.encode().unwrap(), inventory.encode().unwrap()].join(&b'\n');
        let bound = X509Snapshot::bind_java_tls_records(&wire).unwrap();
        let encoded = bound.encode().unwrap();
        let body: Value = serde_json::from_slice(&encoded).unwrap();
        if format == Format::JavaTlsArguments {
            assert!(body["java_tls_stores"]
                .get("configuration_source")
                .is_none());
        } else {
            assert_eq!(
                body["java_tls_stores"]["configuration_source"],
                "properties"
            );
        }
        let replay = X509Snapshot::decode(&encoded).unwrap();
        let graph = replay.graph().unwrap();
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|entry| entry.rule_id == source_rule));
        let role = replay.java_tls_stores().unwrap().key_store.unwrap();
        assert_eq!(role.observed_format(), Some(store_format));
        assert_eq!(
            role.certificate_positions(replay.recorded_sources().unwrap())
                .count(),
            2
        );
        if store_format == Format::Pkcs12Der {
            let mut invalid = body;
            assert_eq!(
                invalid["java_tls_stores"]["key_store"]["pkcs12_observed"],
                true
            );
            for role in ["key_store", "trust_store"] {
                invalid["java_tls_stores"][role]["jks_observed"] = true.into();
            }
            assert!(X509Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
        }
        let coverage = Pkcs12Coverage::Recorded {
            files: vec![Pkcs12FileCoverage {
                ordinal: 1,
                unread_encrypted_safes: 1.try_into().unwrap(),
            }],
        };
        let mut partial = json!(inventory);
        partial["schema_version"] = json!(9);
        partial["pkcs12_coverage"] = json!(coverage);
        let partial = X509Snapshot::decode(&serde_json::to_vec(&partial).unwrap()).unwrap();
        let observed = partial.with_java_tls_lineage(&lineage);
        if store_format == Format::JksKeystore {
            assert!(observed.is_none());
            continue;
        }
        let graph = observed.unwrap().graph().unwrap();
        assert!(graph.graph().observations.iter().any(|entry| {
            entry.subject_id == "file.17.occ.00001"
                && entry.rule_id == "x509.pkcs12-encrypted-safes-unread.v1"
        }));
        assert_eq!(
            graph
                .graph()
                .relationships
                .iter()
                .filter(|edge| {
                    edge.from_id == "file.17.occ.00001" && edge.to_id.starts_with("occurrence.")
                })
                .count(),
            2
        );
    }
}

#[test]
fn declares_temporal_workload_references_on_exact_format_samples() {
    use ds_domain::{
        formats::lineage::{FormatLineage, MAX_BYTES},
        graph::{Confidence, Relation},
    };

    let bytes = include_bytes!("../../../fixtures/format-lineage-v1.json");
    let report = FormatLineage::decode(bytes).unwrap();
    assert!(FormatLineage::decode_stored(bytes).is_none());
    assert_eq!(
        FormatLineage::decode_stored(&report.encode().unwrap()).as_ref(),
        Some(&report)
    );
    let graph = report.graph().unwrap();
    assert!(graph.has_incomplete_coverage());
    assert_eq!(graph.graph().scan_runs.len(), 2);
    let links = &graph.graph().relationships;
    assert_eq!(links.len(), 3);
    assert!(links.iter().all(
        |link| link.relation == Relation::References && link.confidence == Confidence::Declared
    ));
    let for_workload = |id| links.iter().find(|link| link.from_id == id).unwrap();
    let first = for_workload("workload.7");
    let second = for_workload("workload.9");
    assert_eq!(first.to_id, "sample.00");
    assert_eq!(first.observation_ids[1], "observation.format.00");
    assert_eq!(second.to_id, "sample.00");
    assert_eq!(first.valid_to, second.valid_from);
    assert_eq!(for_workload("workload.8").to_id, "sample.01");
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|o| o.subject_id == "sample.00" && o.rule_id == "format.v15.json-object"));

    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    let mut reversed = fixture.clone();
    reversed["references"].as_array_mut().unwrap().reverse();
    assert_eq!(
        FormatLineage::decode(&serde_json::to_vec(&reversed).unwrap()),
        Some(report)
    );
    for (path, value) in [
        ("/schema_version", json!(2)),
        ("/references/0/workload", json!(0)),
        ("/references/0/occurrence", json!(2)),
        ("/references/0/observed_ns", json!(1772323199999999999_i64)),
        ("/references/0/valid_to_ns", json!(1772323200000000000_i64)),
        ("/references/0", fixture["references"][1].clone()),
        (
            "/references/0",
            json!([7, 0, 1772323200000000000_i64, 1772323200000000000_i64]),
        ),
    ] {
        let mut bad = fixture.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut bad = fixture;
    bad["references"][0]["source_path"] = json!("synthetic-canary");
    assert!(FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
    assert!(FormatLineage::decode(&vec![b' '; MAX_BYTES + 1]).is_none());
}

const AT: &str = "2026-03-01T00:00:00Z";

#[test]
fn comparison_keeps_unassessed_credential_evidence_distinct_from_no_match() {
    use ds_domain::formats::{
        comparison::CredentialEvidenceChange,
        credential_coverage::{Status, UnassessedReason},
    };

    let mut bearer = CredentialPatterns::default();
    bearer.insert(CredentialPattern::HttpBearer);
    let earlier = FormatSnapshot::with_credential_values(
        AT,
        vec![(Format::JsonObject, CredentialValueKind::Literal.into())],
        None,
    )
    .unwrap()
    .with_credential_patterns(vec![bearer])
    .unwrap();
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![
            (Format::DocumentLimit, Default::default()),
            (Format::Opaque, Default::default()),
        ],
        None,
    )
    .unwrap();
    for (position, reason, lexical) in [
        (0, UnassessedReason::DocumentLimit, Status::NoMatch),
        (
            1,
            UnassessedReason::Opaque,
            Status::Unassessed {
                reason: UnassessedReason::Opaque,
            },
        ),
    ] {
        let pair = ComparisonSnapshot::from_snapshots(&earlier, &later, [0, position]).unwrap();
        let bytes = pair.encode().unwrap();
        let reopened = ComparisonSnapshot::decode_stored(&bytes).unwrap();
        let changes = reopened.changes().unwrap();
        let unassessed = Status::Unassessed { reason };
        assert_eq!(
            changes.credential_evidence_changes,
            [
                CredentialEvidenceChange {
                    label: "potential-credential-field",
                    earlier: Status::Observed,
                    later: unassessed,
                },
                CredentialEvidenceChange {
                    label: "credential-value-literal",
                    earlier: Status::Observed,
                    later: unassessed,
                },
                CredentialEvidenceChange {
                    label: "credential-pattern-http-bearer",
                    earlier: Status::Observed,
                    later: lexical,
                },
            ]
        );
        assert_eq!(
            changes.credential_evidence_changes,
            pair.changes().unwrap().credential_evidence_changes
        );
        assert!(changes.incomplete_source_coverage);
        assert!(serde_json::from_slice::<Value>(&bytes)
            .unwrap()
            .get("credential_evidence_changes")
            .is_none());
    }
}

#[test]
fn archived_samples_with_different_rules_replay_only_recorded_evidence() {
    use ds_domain::formats::comparison::{RulePolicy, View, MAX_BYTES};

    let earlier: &[u8] = br#"{"schema_version":1,"rule_version":6,"observed_at":"2026-03-01T00:00:00Z","samples":[["json_object",true]]}"#;
    let mut bearer = CredentialPatterns::default();
    bearer.insert(CredentialPattern::HttpBearer);
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::DocumentLimit, Default::default())],
        None,
    )
    .unwrap()
    .with_credential_patterns(vec![bearer])
    .unwrap();
    let lines = [earlier, b"\n", &later.encode().unwrap(), b"\n"].concat();
    assert!(ComparisonSnapshot::from_report_lines(&lines, [0, 0]).is_none());
    let pair = ComparisonSnapshot::from_report_lines_with_policy(
        &lines,
        [0, 0],
        RulePolicy::AllowDifferent,
    )
    .unwrap();
    let bytes = pair.encode().unwrap();
    assert!(bytes.len() <= MAX_BYTES);
    assert_eq!(pair.schema_version(), 2);
    assert!(pair.changes().is_none());
    let replay = ComparisonSnapshot::decode_stored(&bytes).unwrap();
    assert_eq!(replay, pair);
    let View::RecordedOnly(recorded) = replay.view() else {
        panic!("different detector rules must yield recorded observations");
    };
    assert_eq!(recorded.earlier_rule_version, 6);
    assert_eq!(recorded.later_rule_version, RULE_VERSION);
    assert_eq!(
        recorded.recorded_earlier,
        ["json-object", "potential-credential-field"]
    );
    assert_eq!(
        recorded.recorded_later,
        ["document-limit", "credential-pattern-http-bearer"]
    );
    assert!(recorded.incomplete_source_coverage);

    let wire: Value = serde_json::from_slice(&bytes).unwrap();
    for (field, invalid) in [
        ("schema_version", json!(1)),
        ("schema_version", json!(3)),
        ("rule_version", json!(6)),
        ("rule_version", Value::Null),
        ("earlier_rule_version", json!(RULE_VERSION)),
        ("earlier_rule_version", json!(7)),
        ("earlier_rule_version", Value::Null),
        ("later_rule_version", json!(15)),
        ("later_rule_version", json!(RULE_VERSION + 1)),
    ] {
        let mut tampered = wire.clone();
        tampered[field] = invalid;
        assert!(
            ComparisonSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut missing = wire.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("later_rule_version");
    assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
    let mut reordered = wire;
    reordered["later"]["observed_at"] = json!("2026-03-01T01:00:00+01:00");
    assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&reordered).unwrap()).is_none());
    let duplicate = String::from_utf8(bytes).unwrap().replacen(
        r#""earlier_rule_version":6"#,
        r#""earlier_rule_version":6,"earlier_rule_version":6"#,
        1,
    );
    assert!(ComparisonSnapshot::decode(duplicate.as_bytes()).is_none());
    let prefix = FormatSnapshot::with_prefix_samples(
        "2026-03-02T00:00:00Z",
        vec![(Format::ZipHeader, Default::default())],
        Some(FormatTreeCoverage {
            entries_visited: 1,
            files_classified: 1,
            skipped_sample_limit: 0,
            skipped_oversized: 0,
        }),
        vec![0],
    )
    .unwrap();
    let lines = [earlier, b"\n", &prefix.encode().unwrap(), b"\n"].concat();
    assert!(ComparisonSnapshot::from_report_lines_with_policy(
        &lines,
        [0, 0],
        RulePolicy::AllowDifferent
    )
    .is_none());
}

#[test]
fn compares_explicit_complete_samples_under_the_same_rules() {
    let mut bearer = CredentialPatterns::default();
    bearer.insert(CredentialPattern::HttpBearer);
    let earlier = FormatSnapshot::with_credential_values(
        AT,
        vec![
            (Format::Opaque, Default::default()),
            (Format::JsonObject, CredentialValueKind::Literal.into()),
        ],
        None,
    )
    .unwrap()
    .with_credential_patterns(vec![CredentialPatterns::default(), bearer])
    .unwrap();
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::JsonObject, CredentialValueKind::Reference.into())],
        None,
    )
    .unwrap();
    let pair = ComparisonSnapshot::from_snapshots(&earlier, &later, [1, 0]).unwrap();
    let result = pair.changes().unwrap();
    assert_eq!(result.earlier.position(), 1);
    assert_eq!(result.later.position(), 0);
    assert!(result.incomplete_source_coverage);
    assert_eq!(
        result.observed_earlier_only,
        ["credential-value-literal", "credential-pattern-http-bearer"]
    );
    assert_eq!(result.observed_later_only, ["credential-value-reference"]);
    assert_eq!(
        result.observed_in_both,
        ["json-object", "potential-credential-field"]
    );
    let encoded = serde_json::to_vec(&pair).unwrap();
    assert_eq!(ComparisonSnapshot::decode(&encoded), Some(pair));
    assert!(ComparisonSnapshot::from_snapshots(&later, &earlier, [0, 1]).is_none());
    assert!(ComparisonSnapshot::from_snapshots(&earlier, &later, [2, 0]).is_none());

    let mut legacy = serde_json::to_value(&later).unwrap();
    legacy["rule_version"] = json!(RULE_VERSION - 1);
    let legacy = FormatSnapshot::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(ComparisonSnapshot::from_snapshots(&earlier, &legacy, [1, 0]).is_none());

    let prefix = FormatSnapshot::with_prefix_samples(
        "2026-03-02T00:00:00Z",
        vec![(Format::ZipHeader, Default::default())],
        Some(FormatTreeCoverage {
            entries_visited: 1,
            files_classified: 1,
            skipped_oversized: 0,
            skipped_sample_limit: 0,
        }),
        vec![0],
    )
    .unwrap();
    assert!(ComparisonSnapshot::from_snapshots(&earlier, &prefix, [1, 0]).is_none());

    let canonical: Value = serde_json::from_slice(&encoded).unwrap();
    for (field, invalid) in [
        ("observed_at", json!("2026-03-01T01:00:00+01:00")),
        ("position", json!(64)),
        ("credential_value_kinds", json!(null)),
        ("credential_patterns", json!(16)),
        ("format", json!("unrecognized_header")),
        ("path", json!("synthetic-private-name")),
    ] {
        let mut tampered = canonical.clone();
        tampered["later"][field] = invalid;
        assert!(
            ComparisonSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut lines = earlier.encode().unwrap();
    lines.push(b'\n');
    lines.extend(later.encode().unwrap());
    lines.push(b'\n');
    assert!(ComparisonSnapshot::from_report_lines(&lines, [1, 0]).is_some());
    lines.push(b'\n');
    assert!(ComparisonSnapshot::from_report_lines(&lines, [1, 0]).is_none());
}

#[test]
fn der_format_observations_require_rule_version_twelve_and_whole_files() {
    let rows = [
        Format::CertificateDer,
        Format::CertificateRequestDer,
        Format::SpkiPublicKeyDer,
        Format::Pkcs8PrivateKeyDer,
    ];
    let snapshot = FormatSnapshot::with_credential_values(
        AT,
        rows.into_iter()
            .map(|format| (format, Default::default()))
            .collect(),
        None,
    )
    .unwrap();
    let bytes = snapshot.encode().unwrap();
    assert_eq!(
        FormatSnapshot::decode_stored(&bytes).as_ref(),
        Some(&snapshot)
    );
    let graph = snapshot.graph().unwrap();
    for (row, observation) in rows.into_iter().zip(&graph.graph().observations) {
        assert_eq!(
            observation.rule_id,
            format!("format.v{RULE_VERSION}.{}", row.label())
        );
        assert_eq!(
            FormatEvidence::from_rule_id(&observation.rule_id),
            Some(FormatEvidence::Detected(row))
        );
        assert!(FormatEvidence::from_rule_id(&format!("format.v11.{}", row.label())).is_none());
        assert_eq!(
            FormatEvidence::from_rule_id(&format!("format.v12.{}", row.label())),
            Some(FormatEvidence::Detected(row))
        );
        assert!(FormatSnapshot::with_prefix_samples(
            AT,
            vec![(row, Default::default())],
            Some(FormatTreeCoverage {
                entries_visited: 1,
                files_classified: 1,
                skipped_oversized: 0,
                skipped_sample_limit: 0
            }),
            vec![0],
        )
        .is_none());
    }
    let mut older = serde_json::to_value(snapshot).unwrap();
    older["rule_version"] = json!(11);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&older).unwrap()).is_none());
    older["samples"] = json!([
        ["certificate_armor", false],
        ["opaque", false],
        ["private_key_armor", false],
        ["opaque", false]
    ]);
    let saved = FormatSnapshot::decode(&serde_json::to_vec(&older).unwrap()).unwrap();
    assert!(saved
        .graph()
        .unwrap()
        .graph()
        .observations
        .iter()
        .all(|o| o.rule_id.starts_with("format.v11.")));
}

#[test]
fn x509_crl_formats_distinguish_complete_envelopes_from_header_evidence() {
    for (format, introduced) in [
        (Format::X509CrlDer, 41),
        (Format::X509CrlPem, 41),
        (Format::X509CrlBundlePem, 70),
    ] {
        let samples = vec![(format, Default::default())];
        assert!(FormatSnapshot::with_prefix_samples(AT, samples.clone(), None, vec![0]).is_none());
        let report = FormatSnapshot::with_credential_values(AT, samples, None).unwrap();
        let mut archived = serde_json::to_value(report).unwrap();
        archived["rule_version"] = json!(introduced - 1);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
        archived["rule_version"] = json!(introduced);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_some());
    }

    let header = vec![(Format::X509CrlArmor, Default::default())];
    assert!(FormatSnapshot::with_credential_values(AT, header.clone(), None).is_none());
    let report = FormatSnapshot::with_prefix_samples(AT, header, None, vec![0]).unwrap();
    let evidence = report.sample_evidence(0).unwrap();
    assert!(evidence.prefix_only);
    assert_eq!(evidence.observations, ["x509-crl-armor", "prefix-sample"]);
}

#[test]
fn pem_request_snapshots_distinguish_complete_requests_from_prefixes() {
    let rows = vec![
        (Format::CertificateRequestPem, Default::default()),
        (Format::CertificateRequestArmor, Default::default()),
    ];
    let coverage = Some(FormatTreeCoverage {
        entries_visited: 2,
        files_classified: 2,
        skipped_oversized: 0,
        skipped_sample_limit: 0,
    });
    assert!(FormatSnapshot::with_credential_values(AT, rows.clone(), coverage).is_none());
    assert!(FormatSnapshot::with_prefix_samples(AT, rows.clone(), coverage, vec![0, 1]).is_none());
    let snapshot = FormatSnapshot::with_prefix_samples(AT, rows, coverage, vec![1]).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        ["certificate-request-pem"]
    );
    assert_eq!(
        snapshot.sample_evidence(1).unwrap().observations,
        ["certificate-request-armor", "prefix-sample"]
    );
    let encoded = snapshot.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&encoded), Some(snapshot));
    let mut prior: Value = serde_json::from_slice(&encoded).unwrap();
    prior["rule_version"] = json!(46);
    assert!(FormatSnapshot::decode_stored(&serde_json::to_vec(&prior).unwrap()).is_none());
}

#[test]
fn certificate_and_pkcs8_pem_labels_require_complete_rule_48_samples() {
    let coverage = Some(FormatTreeCoverage {
        entries_visited: 1,
        files_classified: 1,
        skipped_oversized: 0,
        skipped_sample_limit: 0,
    });
    for (format, label) in [
        (Format::CertificatePem, "certificate-pem"),
        (Format::Pkcs8PrivateKeyPem, "pkcs8-private-key-pem"),
        (Format::EncryptedPkcs8Pem, "encrypted-pkcs8-pem"),
    ] {
        let rows = vec![(format, Default::default())];
        assert!(FormatSnapshot::with_prefix_samples(AT, rows.clone(), coverage, vec![0]).is_none());
        assert!(FormatSnapshot::with_credential_values(
            AT,
            vec![(format, CredentialValueKind::Literal.into())],
            None
        )
        .is_none());
        let snapshot = FormatSnapshot::with_credential_values(AT, rows, None).unwrap();
        assert_eq!(snapshot.sample_evidence(0).unwrap().observations, [label]);
        let graph = snapshot.graph().unwrap();
        let rule = &graph.graph().observations[0].rule_id;
        assert_eq!(
            FormatEvidence::from_rule_id(rule),
            Some(FormatEvidence::Detected(format))
        );
        assert!(FormatEvidence::from_rule_id(&format!("format.v47.{label}")).is_none());
        let mut wire = serde_json::to_value(snapshot).unwrap();
        wire["rule_version"] = json!(47);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
        wire["rule_version"] = json!(48);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_some());
    }
}

#[test]
fn mixed_pem_records_exactly_the_certificate_and_the_observed_key_type() {
    use ds_domain::formats::SampleEvidence;

    for (format, key) in [
        (
            Format::CertificateWithPkcs8KeyPem,
            Format::Pkcs8PrivateKeyPem,
        ),
        (
            Format::CertificateWithEncryptedPkcs8KeyPem,
            Format::EncryptedPkcs8Pem,
        ),
    ] {
        let rows = vec![(format, Default::default())];
        assert!(FormatSnapshot::with_prefix_samples(AT, rows.clone(), None, vec![0]).is_none());
        let snapshot = FormatSnapshot::with_credential_values(AT, rows, None).unwrap();
        let sample = snapshot.sample_evidence(0).unwrap();
        assert_eq!(
            sample.observations,
            [format.label(), "certificate-pem", key.label()]
        );
        let graph = snapshot.graph().unwrap();
        let mut graph_labels = graph
            .graph()
            .observations
            .iter()
            .filter_map(FormatEvidence::from_observation)
            .map(FormatEvidence::label)
            .collect::<Vec<_>>();
        graph_labels.sort_unstable();
        let mut labels = sample.observations.clone();
        labels.sort_unstable();
        assert_eq!(graph_labels, labels);
        let wire = serde_json::to_value(&sample).unwrap();
        assert_eq!(
            serde_json::from_value::<SampleEvidence>(wire.clone()).unwrap(),
            sample
        );

        for observations in [
            json!([format.label(), "certificate-pem"]),
            json!([format.label(), "certificate-pem", key.label(), key.label()]),
            json!([format.label(), "certificate-pem", "spki-public-key-der"]),
            json!(["certificate-pem", key.label()]),
        ] {
            let mut altered = wire.clone();
            altered["observations"] = observations;
            assert!(serde_json::from_value::<SampleEvidence>(altered).is_err());
        }
        let mut old = wire;
        old["rule_version"] = json!(48);
        assert!(serde_json::from_value::<SampleEvidence>(old).is_err());
    }
}

#[test]
fn http_credential_lists_require_a_full_rule_50_sample_with_password_evidence() {
    let format = Format::HttpCredentialUrlList;
    let rows = vec![(format, CredentialValueKind::Literal.into())];
    let encoded = FormatSnapshot::with_credential_values(AT, rows.clone(), None)
        .unwrap()
        .encode()
        .unwrap();
    assert!(FormatSnapshot::with_prefix_samples(AT, rows, None, vec![0]).is_none());
    assert!(
        FormatSnapshot::with_credential_values(AT, vec![(format, Default::default())], None)
            .is_none()
    );
    for kind in [
        CredentialValueKind::Reference,
        CredentialValueKind::Unclassified,
    ] {
        assert!(
            FormatSnapshot::with_credential_values(AT, vec![(format, kind.into())], None).is_none()
        );
    }

    let mut archived: Value = serde_json::from_slice(&encoded).unwrap();
    archived["rule_version"] = json!(49);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
    archived["rule_version"] = json!(50);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_some());
    assert!(FormatSnapshot::decode_stored(&encoded).is_some());
}

#[test]
fn envelope_evidence_requires_its_introducing_rule_for_whole_files_and_prefixes() {
    for (format, label, version) in [
        (Format::AgeHeader, "age-header", 45),
        (Format::AgeArmor, "age-armor", 45),
        (Format::AnsibleVaultEnvelope, "ansible-vault-envelope", 52),
    ] {
        for prefix in [false, true] {
            let positions = if prefix { vec![0] } else { Vec::new() };
            let report = FormatSnapshot::with_prefix_samples(
                AT,
                vec![(format, Default::default())],
                None,
                positions,
            )
            .unwrap();
            let mut labels = vec![label];
            if prefix {
                labels.push("prefix-sample");
            }
            let evidence = report.sample_evidence(0).unwrap();
            assert_eq!(evidence.prefix_only, prefix);
            assert_eq!(evidence.observations, labels);

            let mut archived = serde_json::to_value(report).unwrap();
            archived["rule_version"] = json!(version - 1);
            assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
            archived["rule_version"] = json!(version);
            assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_some());
        }
    }
}

#[test]
fn encrypted_pkcs8_requires_rule_fourteen_and_a_complete_sample() {
    let rows = vec![(Format::EncryptedPkcs8Der, Default::default())];
    let coverage = FormatTreeCoverage {
        entries_visited: 1,
        files_classified: 1,
        skipped_oversized: 0,
        skipped_sample_limit: 0,
    };
    assert!(
        FormatSnapshot::with_prefix_samples(AT, rows.clone(), Some(coverage), vec![0]).is_none()
    );
    let report = FormatSnapshot::with_credential_values(AT, rows, None).unwrap();
    let graph = report.graph().unwrap();
    let rule = &graph.graph().observations[0].rule_id;
    assert_eq!(rule, &format!("format.v{RULE_VERSION}.encrypted-pkcs8-der"));
    assert_eq!(
        FormatEvidence::from_rule_id(rule),
        Some(FormatEvidence::Detected(Format::EncryptedPkcs8Der))
    );
    assert!(FormatEvidence::from_rule_id("format.v13.encrypted-pkcs8-der").is_none());
    let mut archived = serde_json::to_value(report).unwrap();
    archived["rule_version"] = json!(14);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_some());
    archived["rule_version"] = json!(13);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
}

#[test]
fn pkcs12_label_requires_rule_fifteen_and_whole_file_evidence() {
    let format = Format::Pkcs12Der;
    let samples = vec![(format, Default::default())];
    let coverage = FormatTreeCoverage {
        entries_visited: 1,
        files_classified: 1,
        skipped_oversized: 0,
        skipped_sample_limit: 0,
    };
    assert!(
        FormatSnapshot::with_prefix_samples(AT, samples.clone(), Some(coverage), vec![0]).is_none()
    );
    assert!(FormatSnapshot::with_credential_values(
        AT,
        vec![(format, CredentialValueKind::Literal.into())],
        None
    )
    .is_none());
    let current = FormatSnapshot::with_credential_values(AT, samples, None).unwrap();
    let graph = current.graph().unwrap();
    let rule = &graph.graph().observations[0].rule_id;
    assert_eq!(rule, &format!("format.v{RULE_VERSION}.pkcs12-der"));
    assert_eq!(
        FormatEvidence::from_rule_id(rule),
        Some(FormatEvidence::Detected(format))
    );
    assert!(FormatEvidence::from_rule_id("format.v14.pkcs12-der").is_none());
    let mut archived = serde_json::to_value(current).unwrap();
    archived["rule_version"] = json!(14);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
}

#[test]
fn jks_label_requires_rule_twenty_nine_and_whole_file_evidence() {
    let format = Format::JksKeystore;
    let samples = vec![(format, Default::default())];
    assert!(FormatSnapshot::with_prefix_samples(AT, samples.clone(), None, vec![0]).is_none());
    assert!(FormatSnapshot::with_credential_values(
        AT,
        vec![(format, CredentialValueKind::Literal.into())],
        None,
    )
    .is_none());
    let report = FormatSnapshot::with_credential_values(AT, samples, None).unwrap();
    let mut archived = serde_json::to_value(report).unwrap();
    archived["rule_version"] = json!(29);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_some());
    archived["rule_version"] = json!(28);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
    assert_eq!(
        FormatEvidence::from_rule_id("format.v29.jks-keystore"),
        Some(FormatEvidence::Detected(format)),
    );
    assert!(FormatEvidence::from_rule_id("format.v28.jks-keystore").is_none());
}

#[test]
fn document_limit_is_versioned_whole_text_without_structured_field_evidence() {
    let sample = Format::DocumentLimit;
    let mut shapes = CredentialPatterns::default();
    shapes.insert(CredentialPattern::HttpBearer);
    let snapshot =
        FormatSnapshot::with_credential_values(AT, vec![(sample, Default::default())], None)
            .unwrap()
            .with_credential_patterns(vec![shapes])
            .unwrap();
    let bytes = snapshot.encode().unwrap();
    assert_eq!(
        FormatSnapshot::decode_stored(&bytes).as_ref(),
        Some(&snapshot)
    );
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        ["document-limit", "credential-pattern-http-bearer"]
    );
    assert_eq!(
        FormatEvidence::from_rule_id("format.v16.document-limit"),
        Some(FormatEvidence::Detected(sample))
    );
    assert!(FormatEvidence::from_rule_id("format.v15.document-limit").is_none());
    assert!(FormatSnapshot::with_credential_values(
        AT,
        vec![(sample, CredentialValueKind::Literal.into())],
        None
    )
    .is_none());
    assert!(FormatSnapshot::with_prefix_samples(
        AT,
        vec![(sample, Default::default())],
        Some(FormatTreeCoverage {
            entries_visited: 1,
            files_classified: 1,
            skipped_sample_limit: 0,
            skipped_oversized: 0,
        }),
        vec![0]
    )
    .is_none());

    let mut archived = serde_json::to_value(snapshot).unwrap();
    archived["rule_version"] = json!(15);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).is_none());
    archived["samples"][0] = json!("malformed");
    let older = FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).unwrap();
    let graph = older.graph().unwrap();
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|observation| observation.rule_id == "format.v15.malformed"));
    assert_eq!(older.sample_evidence(0).unwrap().rule_version, 15);
}

#[test]
fn known_hosts_observation_requires_the_rule_version_that_introduced_it() {
    let sample = Format::SshKnownHosts;
    let snapshot =
        FormatSnapshot::with_credential_values(AT, vec![(sample, Default::default())], None)
            .unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        ["ssh-known-hosts"]
    );
    let bytes = snapshot.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(snapshot));
    let mut stale: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    stale["rule_version"] = serde_json::json!(16);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert!(FormatEvidence::from_rule_id("format.v16.ssh-known-hosts").is_none());
    assert_eq!(
        FormatEvidence::from_rule_id("format.v17.ssh-known-hosts"),
        Some(FormatEvidence::Detected(sample))
    );
}

#[test]
fn registry_auth_evidence_is_versioned_and_assessed_for_credential_queries() {
    use ds_domain::formats::credential_coverage::Counts;
    let evidence = FormatEvidence::CredentialValue(CredentialValueKind::Reference);
    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![
            (
                Format::RegistryAuthJson,
                CredentialValueKind::Reference.into(),
            ),
            (Format::RegistryAuthJson, Default::default()),
        ],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "registry-auth-json",
            "potential-credential-field",
            "credential-value-reference"
        ]
    );
    assert_eq!(
        report.credential_coverage(evidence).unwrap().counts,
        Counts {
            observed: 1,
            no_match: 1,
            unassessed: 0,
        }
    );
    let canonical = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&canonical), Some(report));
    let mut stale: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    stale["rule_version"] = serde_json::json!(17);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert!(FormatEvidence::from_rule_id("format.v17.registry-auth-json").is_none());
}

#[test]
fn dockercfg_requires_the_new_rule_and_an_auth_value_shape() {
    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![(Format::DockerCfgJson, CredentialValueKind::Literal.into())],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "dockercfg-json",
            "potential-credential-field",
            "credential-value-literal"
        ]
    );
    let bytes = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(report));
    let mut stale: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    stale["rule_version"] = serde_json::json!(73);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert!(FormatEvidence::from_rule_id("format.v73.dockercfg-json").is_none());
    for kinds in [CredentialValueKind::Reference.into(), Default::default()] {
        assert!(FormatSnapshot::with_credential_values(
            AT,
            vec![(Format::DockerCfgJson, kinds)],
            None,
        )
        .is_none());
    }
}

#[test]
fn aws_profile_evidence_retains_the_detector_version() {
    use ds_domain::formats::credential_coverage::Counts;
    let format = FormatEvidence::Detected(Format::AwsSharedProfile);
    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![(
            Format::AwsSharedProfile,
            CredentialValueKind::Reference.into(),
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "aws-shared-profile",
            "potential-credential-field",
            "credential-value-reference"
        ]
    );
    assert_eq!(
        report
            .credential_coverage(FormatEvidence::CredentialValue(
                CredentialValueKind::Reference
            ))
            .unwrap()
            .counts,
        Counts {
            observed: 1,
            no_match: 0,
            unassessed: 0
        }
    );
    let bytes = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(report));
    let mut stale: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    stale["rule_version"] = serde_json::json!(32);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert!(FormatEvidence::from_rule_id("format.v32.aws-shared-profile").is_none());
    assert_eq!(
        FormatEvidence::from_rule_id("format.v33.aws-shared-profile"),
        Some(format)
    );
}

#[test]
fn gnupg_options_validate_the_rule_and_the_supported_field_evidence() {
    use ds_domain::formats::CredentialValueKind::{Empty, Literal, Reference, Unclassified};
    use ds_domain::formats::CredentialValueKinds;

    let mut key_evidence = CredentialValueKinds::from(Empty);
    key_evidence |= Literal.into();
    key_evidence |= Reference.into();

    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![
            (Format::GnuPgConfig, key_evidence),
            (Format::GnuPgAgentConfig, Reference.into()),
            (Format::GnuPgAgentConfig, Default::default()),
        ],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(1).unwrap().observations,
        [
            "gnupg-agent-config",
            "potential-credential-field",
            "credential-value-reference",
        ]
    );
    assert_eq!(
        report.sample_evidence(2).unwrap().observations,
        ["gnupg-agent-config"]
    );
    for (format, kind) in [
        (Format::GnuPgAgentConfig, Literal),
        (Format::GnuPgConfig, Unclassified),
    ] {
        assert!(
            FormatSnapshot::with_credential_values(AT, vec![(format, kind.into())], None).is_none()
        );
    }
    let bytes = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(report));
    let mut stale: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    stale["rule_version"] = serde_json::json!(33);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    for (label, format) in [
        ("gnupg-config", Format::GnuPgConfig),
        ("gnupg-agent-config", Format::GnuPgAgentConfig),
    ] {
        assert_eq!(
            FormatEvidence::from_rule_id(&format!("format.v33.{label}")),
            None
        );
        assert_eq!(
            FormatEvidence::from_rule_id(&format!("format.v34.{label}")),
            Some(FormatEvidence::Detected(format))
        );
    }
}

#[test]
fn gradle_evidence_requires_the_gradle_detector_version() {
    use CredentialValueKind::{Empty, Literal, Reference, Unclassified};

    let report = FormatSnapshot::with_credential_values(
        AT,
        [Empty, Literal, Reference, Unclassified]
            .into_iter()
            .map(|kind| (Format::GradleProperties, kind.into()))
            .collect(),
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(2).unwrap().observations,
        [
            "gradle-properties",
            "potential-credential-field",
            "credential-value-reference",
        ]
    );
    let bytes = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(report));
    let mut stale: Value = serde_json::from_slice(&bytes).unwrap();
    stale["rule_version"] = json!(34);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert_eq!(
        FormatEvidence::from_rule_id("format.v34.gradle-properties"),
        None
    );
    assert_eq!(
        FormatEvidence::from_rule_id("format.v35.gradle-properties"),
        Some(FormatEvidence::Detected(Format::GradleProperties))
    );
}

#[test]
fn cargo_registry_credentials_require_a_complete_sample_and_rule_36() {
    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![(
            Format::CargoRegistryCredentials,
            CredentialValueKind::Literal.into(),
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "cargo-registry-credentials",
            "potential-credential-field",
            "credential-value-literal"
        ]
    );
    let encoded = report.encode().unwrap();
    let mut observation = serde_json::to_value(report.sample_evidence(0).unwrap()).unwrap();
    observation["observations"][2] = json!("credential-value-reference");
    assert!(serde_json::from_value::<ds_domain::formats::SampleEvidence>(observation).is_err());
    assert_eq!(FormatSnapshot::decode_stored(&encoded), Some(report));
    let mut stale: Value = serde_json::from_slice(&encoded).unwrap();
    stale["rule_version"] = json!(35);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert_eq!(
        FormatEvidence::from_rule_id("format.v35.cargo-registry-credentials"),
        None
    );
    assert_eq!(
        FormatEvidence::from_rule_id("format.v36.cargo-registry-credentials"),
        Some(FormatEvidence::Detected(Format::CargoRegistryCredentials))
    );
    assert!(FormatSnapshot::with_prefix_samples(
        AT,
        vec![(Format::CargoRegistryCredentials, Default::default())],
        None,
        vec![0],
    )
    .is_none());
    for kinds in [
        Default::default(),
        CredentialValueKind::Reference.into(),
        CredentialValueKind::Unclassified.into(),
    ] {
        assert!(FormatSnapshot::with_credential_values(
            AT,
            vec![(Format::CargoRegistryCredentials, kinds)],
            None,
        )
        .is_none());
    }
    let opaque_auth = FormatSnapshot::with_credential_values(
        AT,
        vec![(
            Format::DockerCfgJson,
            CredentialValueKind::Unclassified.into(),
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        opaque_auth
            .credential_coverage(FormatEvidence::CredentialValue(
                CredentialValueKind::Literal
            ))
            .unwrap()
            .counts
            .unassessed,
        1
    );
}

#[test]
fn htpasswd_verifier_evidence_requires_a_complete_sample_and_rule_37() {
    let format = Format::Htpasswd;
    let kinds = CredentialValueKind::Unclassified.into();
    let report = FormatSnapshot::with_credential_values(AT, vec![(format, kinds)], None).unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "htpasswd",
            "potential-credential-field",
            "credential-value-unclassified"
        ]
    );
    let bytes = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(report));
    assert!(
        FormatSnapshot::with_prefix_samples(AT, vec![(format, kinds)], None, vec![0]).is_none()
    );
    for invalid in [
        Default::default(),
        CredentialValueKind::Empty.into(),
        CredentialValueKind::Literal.into(),
        CredentialValueKind::Reference.into(),
    ] {
        assert!(
            FormatSnapshot::with_credential_values(AT, vec![(format, invalid)], None).is_none()
        );
    }
    assert_eq!(FormatEvidence::from_rule_id("format.v36.htpasswd"), None);
    assert_eq!(
        FormatEvidence::from_rule_id("format.v37.htpasswd"),
        Some(FormatEvidence::Detected(format))
    );
    let mut wire: Value = serde_json::from_slice(&bytes).unwrap();
    wire["rule_version"] = json!(36);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wire).unwrap()).is_none());
}

#[test]
fn apache_auth_evidence_requires_a_complete_sample_and_rule_38() {
    let format = Format::ApacheAuthConfig;
    let kinds = CredentialValueKind::Reference.into();
    let snapshot = FormatSnapshot::with_credential_values(AT, vec![(format, kinds)], None).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        [
            "apache-auth-config",
            "potential-credential-field",
            "credential-value-reference"
        ]
    );
    assert!(
        FormatSnapshot::with_prefix_samples(AT, vec![(format, kinds)], None, vec![0]).is_none()
    );
    assert!(FormatSnapshot::with_credential_values(
        AT,
        vec![(format, CredentialValueKind::Literal.into())],
        None
    )
    .is_none());
    let mut snapshot = serde_json::to_value(snapshot).unwrap();
    snapshot["rule_version"] = json!(37);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&snapshot).unwrap()).is_none());
}

#[test]
fn gradle_lineage_validates_the_role_targets_and_the_source_evidence() {
    use ds_domain::formats::lineage::{gradle_files::GradleFiles, FileReference, FormatLineage};

    let format = FormatSnapshot::with_credential_values(
        AT,
        vec![
            (
                Format::GradleProperties,
                CredentialValueKind::Reference.into(),
            ),
            (Format::JksKeystore, Default::default()),
        ],
        None,
    )
    .unwrap();
    let files = || GradleFiles {
        system_key_store: Some(FileReference::Selected { occurrence: 1 }),
        jvm_trust_store: Some(FileReference::Selected { occurrence: 1 }),
        ..Default::default()
    };
    let projection = FormatLineage::from_gradle_files(format, files()).unwrap();
    let bytes = projection.encode().unwrap();
    assert_eq!(projection.reference_count(), 1);
    assert_eq!(FormatLineage::decode_stored(&bytes), Some(projection));
    let record: Value = serde_json::from_slice(&bytes).unwrap();
    for (field, value) in [
        ("/schema_version", json!(23)),
        ("/schema_version", json!(26)),
        ("/references", json!([])),
        ("/gradle_files/system_key_store/occurrence", json!(0)),
        ("/gradle_files/jvm_trust_store/occurrence", json!(2)),
        (
            "/gradle_files/system_key_store",
            json!({"status":"selected","occurrence":1,"path":"CANARY"}),
        ),
        ("/gradle_files/system_key_store", Value::Null),
    ] {
        let mut bad = record.clone();
        *bad.pointer_mut(field).unwrap() = value;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{field}"
        );
    }
    let missing_reference = FormatSnapshot::with_credential_values(
        AT,
        vec![
            (
                Format::GradleProperties,
                CredentialValueKind::Literal.into(),
            ),
            (Format::JksKeystore, Default::default()),
        ],
        None,
    )
    .unwrap();
    assert!(FormatLineage::from_gradle_files(missing_reference, files()).is_none());
}

#[test]
fn service_format_evidence_requires_the_service_detector_version() {
    let report = FormatSnapshot::with_credential_values(
        AT,
        vec![(
            Format::SystemdService,
            CredentialValueKind::Reference.into(),
        )],
        None,
    )
    .unwrap();
    assert_eq!(
        report.sample_evidence(0).unwrap().observations,
        [
            "systemd-service",
            "potential-credential-field",
            "credential-value-reference"
        ]
    );
    assert_eq!(
        report
            .credential_coverage(FormatEvidence::CredentialValue(
                CredentialValueKind::Reference
            ))
            .unwrap()
            .counts
            .observed,
        1
    );
    let canonical = report.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&canonical), Some(report));
    let mut stale: serde_json::Value = serde_json::from_slice(&canonical).unwrap();
    stale["rule_version"] = serde_json::json!(18);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none());
    assert!(FormatEvidence::from_rule_id("format.v18.systemd-service").is_none());
}

#[test]
fn credential_coverage_distinguishes_unassessed_samples_from_no_match() {
    use ds_domain::formats::credential_coverage::{Counts, Status, UnassessedReason};

    let rows = vec![
        (Format::JsonObject, CredentialValueKind::Literal.into()),
        (Format::JsonObject, Default::default()),
        (Format::DocumentLimit, Default::default()),
        (Format::Malformed, Default::default()),
        (Format::Opaque, Default::default()),
        (Format::KdbxHeader, Default::default()),
        (Format::OtherText, Default::default()),
        (Format::Pgpass, CredentialValueKind::Literal.into()),
        (Format::SshAuthorizedKeys, Default::default()),
    ];
    let mut patterns = vec![CredentialPatterns::default(); rows.len()];
    patterns[2].insert(CredentialPattern::HttpBearer);
    let snapshot = FormatSnapshot::with_prefix_samples(
        AT,
        rows,
        Some(FormatTreeCoverage {
            entries_visited: 15,
            files_classified: 9,
            skipped_sample_limit: 0,
            skipped_oversized: 0,
        }),
        vec![5],
    )
    .unwrap()
    .with_tree_window(5)
    .unwrap()
    .with_credential_patterns(patterns)
    .unwrap()
    .with_tree_skips(FormatTreeSkips {
        symlinks: 1,
        special: 0,
        hard_links: 0,
    })
    .unwrap();
    let blocked = |reason| Status::Unassessed { reason };
    let fields = snapshot
        .credential_coverage(FormatEvidence::PotentialCredentialField)
        .unwrap();
    assert_eq!(
        fields.counts,
        Counts {
            observed: 2,
            no_match: 1,
            unassessed: 6,
        }
    );
    assert_eq!(
        fields
            .samples
            .iter()
            .map(|sample| sample.status)
            .collect::<Vec<_>>(),
        [
            Status::Observed,
            Status::NoMatch,
            blocked(UnassessedReason::DocumentLimit),
            blocked(UnassessedReason::Malformed),
            blocked(UnassessedReason::Opaque),
            blocked(UnassessedReason::PrefixOnly),
            blocked(UnassessedReason::UnsupportedFormat),
            Status::Observed,
            blocked(UnassessedReason::UnsupportedFormat),
        ]
    );
    assert_eq!(fields.samples[0].id, "sample.00");
    assert_eq!(fields.samples[8].id, "sample.08");
    assert_eq!(fields.tree_coverage, snapshot.tree_coverage());
    assert_eq!(fields.tree_window, snapshot.tree_window());
    assert_eq!(fields.tree_skips, snapshot.tree_skips());
    assert!(fields.incomplete_source_coverage && fields.absence_is_not_proof);

    let bearer = snapshot
        .credential_coverage(FormatEvidence::CredentialPattern(
            CredentialPattern::HttpBearer,
        ))
        .unwrap();
    assert_eq!(bearer.samples[2].status, Status::Observed);
    assert_eq!(bearer.samples[3].status, Status::NoMatch);
    assert_eq!(bearer.samples[6].status, Status::NoMatch);
    assert_eq!(
        bearer.samples[8].status,
        blocked(UnassessedReason::UnsupportedFormat)
    );
    let references = snapshot
        .credential_coverage(FormatEvidence::CredentialValue(
            CredentialValueKind::Reference,
        ))
        .unwrap();
    assert_eq!(references.samples[0].status, Status::NoMatch);
    assert_eq!(
        references.samples[7].status,
        blocked(UnassessedReason::UnsupportedFormat)
    );
    assert!(snapshot
        .credential_coverage(FormatEvidence::PrefixSample)
        .is_none());
    assert!(snapshot
        .credential_coverage(FormatEvidence::Detected(Format::Malformed))
        .is_none());

    let older = FormatSnapshot::decode(
        br#"{"schema_version":1,"rule_version":5,"observed_at":"2026-03-01T00:00:00Z","samples":[["json_object",true],["json_object",false]]}"#,
    )
    .unwrap();
    let old_fields = older
        .credential_coverage(FormatEvidence::PotentialCredentialField)
        .unwrap();
    assert_eq!(old_fields.rule_version, 5);
    assert_eq!(old_fields.samples[0].status, Status::Observed);
    assert_eq!(old_fields.samples[1].status, Status::NoMatch);
    let old_values = older
        .credential_coverage(FormatEvidence::CredentialValue(
            CredentialValueKind::Literal,
        ))
        .unwrap();
    assert!(old_values
        .samples
        .iter()
        .all(|sample| sample.status == blocked(UnassessedReason::RuleVersion)));
}

#[test]
fn encrypted_coverage_preserves_whole_and_prefix_evidence_at_the_original_rule_version() {
    use ds_domain::formats::credential_coverage::{Status, UnassessedReason};

    let rows = [
        Format::AgeHeader,
        Format::AgeArmor,
        Format::AnsibleVaultEnvelope,
        Format::EncryptedPkcs8Der,
        Format::EncryptedPkcs8Pem,
        Format::CertificateWithEncryptedPkcs8KeyPem,
        Format::AnsibleVaultEnvelope,
        Format::PrivateKeyArmor,
        Format::Pkcs12Der,
        Format::JksKeystore,
        Format::KdbxHeader,
    ];
    let report = FormatSnapshot::with_prefix_samples(
        AT,
        rows.into_iter()
            .map(|format| (format, Default::default()))
            .collect(),
        Some(FormatTreeCoverage {
            entries_visited: rows.len().try_into().unwrap(),
            files_classified: rows.len().try_into().unwrap(),
            skipped_sample_limit: 0,
            skipped_oversized: 0,
        }),
        vec![6],
    )
    .unwrap();
    let mut archived = serde_json::to_value(&report).unwrap();
    archived["rule_version"] = json!(52);
    let archived = FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).unwrap();

    for label in FormatEvidence::credential_observations() {
        let current = report.credential_coverage(label).unwrap();
        let earlier = archived.credential_coverage(label).unwrap();
        assert_eq!(current.counts, earlier.counts);
        assert_eq!(current.counts.unassessed, rows.len());
        for index in 0..rows.len() {
            let status = |reason| Status::Unassessed { reason };
            let header_reason = if index == 6 {
                UnassessedReason::PrefixOnly
            } else {
                UnassessedReason::UnsupportedFormat
            };
            let original_reason =
                if FormatEvidence::from_rule_id(&format!("format.v52.{}", label.label())).is_some()
                {
                    header_reason
                } else {
                    UnassessedReason::RuleVersion
                };
            let current_reason = if index < 6 {
                UnassessedReason::EncryptedContent
            } else {
                header_reason
            };
            assert_eq!(earlier.samples[index].status, status(original_reason));
            assert_eq!(current.samples[index].status, status(current_reason));
            assert_eq!(
                report
                    .sample_evidence(u8::try_from(index).unwrap())
                    .unwrap()
                    .credential_status(label),
                Some(status(current_reason))
            );
        }
    }
}

#[test]
fn wireguard_key_patterns_round_trip_with_scoped_literal_evidence() {
    use ds_domain::formats::credential_coverage::{Status, UnassessedReason};

    let mut keys = CredentialPatterns::default();
    keys.insert(CredentialPattern::WireguardPrivateKey);
    keys.insert(CredentialPattern::WireguardPresharedKey);
    let sample = |format, kind| {
        FormatSnapshot::with_credential_values(AT, vec![(format, kind)], None).unwrap()
    };
    let snapshot = sample(Format::WireguardConfig, CredentialValueKind::Literal.into())
        .with_credential_patterns(vec![keys])
        .unwrap();
    let bytes = snapshot.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&bytes).unwrap(), snapshot);
    assert!(
        sample(Format::JsonObject, CredentialValueKind::Literal.into())
            .with_credential_patterns(vec![keys])
            .is_none()
    );
    assert!(sample(
        Format::WireguardConfig,
        CredentialValueKind::Reference.into()
    )
    .with_credential_patterns(vec![keys])
    .is_none());
    let rule = FormatEvidence::CredentialPattern(CredentialPattern::WireguardPrivateKey);
    for (format, expected) in [
        (Format::JsonObject, Status::NoMatch),
        (
            Format::Malformed,
            Status::Unassessed {
                reason: UnassessedReason::Malformed,
            },
        ),
    ] {
        let report = sample(format, Default::default())
            .credential_coverage(rule)
            .unwrap();
        assert_eq!(report.samples[0].status, expected);
    }
    let canonical: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(canonical["credential_patterns"], "~30");
    for (field, invalid) in [
        ("rule_version", json!(75)),
        ("credential_patterns", json!("~3")),
        ("credential_patterns", json!("~40")),
        ("credential_patterns", json!("~0f")),
    ] {
        let mut tampered = canonical.clone();
        tampered[field] = invalid;
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
}

#[test]
fn packed_pattern_evidence_is_bounded_and_limited_to_whole_text() {
    let mut samples = vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 63];
    samples.push((Format::JsonObject, CredentialValueKind::Literal.into()));
    let base = FormatSnapshot::with_prefix_samples(
        AT,
        samples,
        Some(FormatTreeCoverage {
            entries_visited: 256,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 192,
        }),
        (0..63).collect(),
    )
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::CredentialConfig); 64],
    )
    .unwrap()
    .with_tree_window(0)
    .unwrap();
    let mut patterns = vec![CredentialPatterns::default(); 64];
    patterns[63].insert(CredentialPattern::HttpBearer);
    patterns[63].insert(CredentialPattern::CompactJwt);
    let snapshot = base.with_credential_patterns(patterns).unwrap();
    let bytes = snapshot.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(FormatSnapshot::decode_stored(&bytes).unwrap(), snapshot);
    let summary = FormatSnapshot::stored_summary(&RunId::parse("81").unwrap(), &bytes).unwrap();
    assert_eq!(summary.snapshot_version, 6);
    assert_eq!(summary.samples_with_credential_patterns, Some(1));
    assert_eq!(summary.field_hints, 1);
    assert_eq!(summary.prefix_samples, Some(63));
    assert_eq!(summary.tree_window.unwrap().next_after, Some(64));
    let graph = snapshot.graph().unwrap();
    for label in ["http-bearer", "compact-jwt"] {
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|o| o.subject_id == "sample.63"
                && o.rule_id == format!("format.v{RULE_VERSION}.credential-pattern-{label}")));
        assert!(
            FormatEvidence::from_rule_id(&format!("format.v12.credential-pattern-{label}"))
                .is_none()
        );
    }
    let original = serde_json::to_value(snapshot).unwrap();
    let mut archived = original.clone();
    archived["rule_version"] = json!(13);
    let archived = FormatSnapshot::decode(&serde_json::to_vec(&archived).unwrap()).unwrap();
    assert!(archived
        .graph()
        .unwrap()
        .graph()
        .observations
        .iter()
        .any(|o| {
            o.subject_id == "sample.63" && o.rule_id == "format.v13.credential-pattern-http-bearer"
        }));
    for (field, invalid) in [
        ("schema_version", json!(5)),
        ("rule_version", json!(12)),
        ("credential_patterns", Value::Null),
        ("credential_patterns", json!("0")),
        ("credential_patterns", json!("0".repeat(64))),
        ("credential_patterns", json!(format!("{}g", "0".repeat(63)))),
        (
            "credential_patterns",
            json!(format!("4{}6", "0".repeat(62))),
        ),
    ] {
        let mut tampered = original.clone();
        tampered[field] = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
}

#[test]
fn uri_evidence_requires_its_introducing_rule_in_every_report() {
    use ds_domain::formats::{
        credential_coverage::{Status, UnassessedReason},
        CredentialValueKinds, SampleEvidence,
    };

    let uri = FormatEvidence::CredentialPattern(CredentialPattern::UriUserPassword);
    let kinds = CredentialValueKinds::try_from(15).unwrap();
    let earlier =
        FormatSnapshot::with_credential_values(AT, vec![(Format::JsonObject, kinds)], None)
            .unwrap()
            .with_credential_patterns(vec![CredentialPatterns::try_from(15).unwrap()])
            .unwrap();
    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::JsonObject, kinds)],
        None,
    )
    .unwrap();
    let mut report: Value = serde_json::from_slice(&earlier.encode().unwrap()).unwrap();
    assert_eq!(report["credential_patterns"], "f");
    assert_eq!(
        earlier.credential_coverage(uri).unwrap().samples[0].status,
        Status::Observed
    );
    assert_eq!(
        later.credential_coverage(uri).unwrap().samples[0].status,
        Status::NoMatch
    );
    report["rule_version"] = json!(22);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&report).unwrap()).is_none());
    report["credential_patterns"] = json!("7");
    let legacy = FormatSnapshot::decode(&serde_json::to_vec(&report).unwrap()).unwrap();
    assert_eq!(
        legacy.credential_coverage(uri).unwrap().samples[0].status,
        Status::Unassessed {
            reason: UnassessedReason::RuleVersion
        }
    );
    assert!(
        FormatEvidence::from_rule_id("format.v22.credential-pattern-uri-user-password").is_none()
    );
    assert_eq!(FormatEvidence::from_rule_id(&uri.rule_id()), Some(uri));

    let sample = earlier.sample_evidence(0).unwrap();
    assert_eq!(sample.observations.len(), 10);
    let mut sample_wire = serde_json::to_value(&sample).unwrap();
    assert_eq!(
        serde_json::from_value::<SampleEvidence>(sample_wire.clone()).unwrap(),
        sample
    );
    sample_wire["rule_version"] = json!(22);
    assert!(serde_json::from_value::<SampleEvidence>(sample_wire).is_err());
    let pair = ComparisonSnapshot::from_snapshots(&earlier, &later, [0, 0]).unwrap();
    assert!(pair
        .changes()
        .unwrap()
        .observed_earlier_only
        .contains(&uri.label()));
    let mut pair_wire = serde_json::to_value(pair).unwrap();
    pair_wire["rule_version"] = json!(22);
    assert!(ComparisonSnapshot::decode(&serde_json::to_vec(&pair_wire).unwrap()).is_none());
}

#[test]
fn tree_window_binds_its_cursor_and_stays_within_the_catalog_budget() {
    let timestamp = format!("2026-03-01T00:00:00.{}Z", "0".repeat(43));
    let snapshot = FormatSnapshot::with_prefix_samples(
        &timestamp,
        vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 64],
        Some(FormatTreeCoverage {
            entries_visited: 256,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 127,
        }),
        (0..64).collect(),
    )
    .unwrap()
    .with_tree_window(64)
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::StructuredConfig); 64],
    )
    .unwrap();
    let canonical = snapshot.encode().unwrap();
    assert!(canonical.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(
        FormatSnapshot::decode_stored(&canonical).as_ref(),
        Some(&snapshot)
    );
    let window = snapshot.tree_window().unwrap();
    assert_eq!(window.after_sample, 64);
    assert_eq!(window.next_after, Some(128));
    let summary = FormatSnapshot::stored_summary(&RunId::parse("81").unwrap(), &canonical).unwrap();
    assert_eq!(summary.tree_window, Some(window));
    assert_eq!(summary.prefix_samples, Some(64));
    assert!(snapshot.graph().unwrap().has_incomplete_coverage());

    let original = serde_json::to_value(snapshot).unwrap();
    for (field, invalid) in [
        ("/tree_window/after_sample", json!(66)),
        ("/tree_window/after_sample", json!(65535)),
        ("/tree_window/next_after", json!(127)),
        ("/tree_window/next_after", Value::Null),
        ("/tree_window", json!([64, 128])),
        ("/tree_window", Value::Null),
        ("/schema_version", json!(4)),
        ("/rule_version", json!(10)),
        ("/tree_coverage/skipped_oversized", json!(1)),
        ("/credential_value_kinds", json!(vec![0; 64])),
        ("/samples/0", json!(["open_pgp_secret_key_header", false])),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut missing = original;
    missing.as_object_mut().unwrap().remove("tree_window");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
}

#[test]
fn tree_skips_are_bound_to_coverage_without_changing_sample_evidence() {
    let timestamp = format!("2026-03-01T00:00:00.{}Z", "0".repeat(43));
    let mut samples = vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 64];
    samples[63].0 = Format::OtherText;
    let mut patterns = vec![CredentialPatterns::default(); 64];
    patterns[63].insert(CredentialPattern::HttpBearer);
    let skips = FormatTreeSkips {
        symlinks: 2,
        special: 1,
        hard_links: 2,
    };
    let observed = FormatSnapshot::with_prefix_samples(
        &timestamp,
        samples,
        Some(FormatTreeCoverage {
            entries_visited: 136,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 3,
        }),
        (0..63).collect(),
    )
    .unwrap()
    .with_tree_window(64)
    .unwrap()
    .with_credential_patterns(patterns)
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::StructuredConfig); 64],
    )
    .unwrap();
    let evidence = [observed.sample_evidence(0), observed.sample_evidence(63)];
    let window = observed.tree_window();
    let snapshot = observed.with_tree_skips(skips).unwrap();
    let canonical = snapshot.encode().unwrap();
    assert!(canonical.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(
        FormatSnapshot::decode_stored(&canonical).as_ref(),
        Some(&snapshot)
    );
    assert_eq!(
        [snapshot.sample_evidence(0), snapshot.sample_evidence(63)],
        evidence
    );
    assert_eq!(snapshot.tree_window(), window);
    let summary = FormatSnapshot::stored_summary(&RunId::parse("81").unwrap(), &canonical).unwrap();
    assert_eq!(summary.snapshot_version, 7);
    assert_eq!(summary.tree_skips, Some(skips));
    assert_eq!(summary.prefix_samples, Some(63));
    assert_eq!(summary.samples_with_credential_patterns, Some(1));
    assert!(snapshot.graph().unwrap().has_incomplete_coverage());

    let original = serde_json::to_value(snapshot).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(6)),
        ("/tree_skips", Value::Null),
        ("/tree_coverage", Value::Null),
        ("/tree_skips/symlinks", json!(3)),
        ("/tree_window/after_sample", json!(65)),
        ("/tree_window/next_after", json!(127)),
        (
            "/tree_skips",
            json!({"symlinks":2,"special":1,"hard_links":2,"path":"synthetic"}),
        ),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut missing = original;
    missing.as_object_mut().unwrap().remove("tree_skips");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
}

#[test]
fn wide_tree_reports_bind_coverage_and_keep_compact_evidence() {
    let timestamp = format!("2026-03-01T00:00:00.{}Z", "0".repeat(43));
    let mut samples = vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 64];
    samples[63].0 = Format::OtherText;
    let mut patterns = vec![CredentialPatterns::default(); 64];
    patterns[63].insert(CredentialPattern::HttpBearer);
    let snapshot = FormatSnapshot::with_prefix_samples(
        &timestamp,
        samples,
        Some(FormatTreeCoverage {
            entries_visited: 1024,
            files_classified: 64,
            skipped_sample_limit: 64,
            skipped_oversized: 0,
        }),
        (0..63).collect(),
    )
    .unwrap()
    .with_tree_window(892)
    .unwrap()
    .with_credential_patterns(patterns)
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::StructuredConfig); 64],
    )
    .unwrap()
    .with_tree_skips(FormatTreeSkips {
        symlinks: 1,
        special: 2,
        hard_links: 1,
    })
    .unwrap();
    let canonical = snapshot.encode().unwrap();
    assert!(canonical.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(
        FormatSnapshot::decode_stored(&canonical).as_ref(),
        Some(&snapshot)
    );
    let summary = FormatSnapshot::stored_summary(&RunId::parse("81").unwrap(), &canonical).unwrap();
    assert_eq!(summary.snapshot_version, 8);
    assert_eq!(summary.tree_window.unwrap().next_after, Some(956));
    assert_eq!(summary.tree_skips, snapshot.tree_skips());
    assert_eq!(summary.samples_with_credential_patterns, Some(1));
    assert_eq!(summary.prefix_samples, Some(63));

    let original = serde_json::to_value(snapshot).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(7)),
        ("/tree_coverage/entries_visited", json!(1025)),
        ("/tree_coverage/entries_visited", json!(1023)),
        ("/tree_window/after_sample", json!(893)),
        ("/tree_window/next_after", json!(957)),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let short = FormatSnapshot::with_credential_values(
        AT,
        vec![(Format::OtherText, Default::default())],
        Some(FormatTreeCoverage {
            entries_visited: 257,
            files_classified: 1,
            skipped_sample_limit: 0,
            skipped_oversized: 0,
        }),
    )
    .unwrap();
    let mut wrong_version = serde_json::to_value(short).unwrap();
    wrong_version["tree_coverage"]["entries_visited"] = json!(256);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wrong_version).unwrap()).is_none());
}

fn mixed() -> FormatSnapshot {
    FormatSnapshot::with_credential_values(
        AT,
        vec![
            (Format::JsonObject, CredentialValueKind::Literal.into()),
            (Format::JsonObject, CredentialValueKind::Reference.into()),
            (Format::Opaque, Default::default()),
        ],
        Some(FormatTreeCoverage {
            entries_visited: 5,
            files_classified: 3,
            skipped_oversized: 1,
            skipped_sample_limit: 0,
        }),
    )
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::Keepass), None, Some(Profile::SshConfig)],
    )
    .unwrap()
}

#[test]
fn filename_and_content_observe_the_same_occurrence_with_separate_methods() {
    let snapshot = mixed();
    let canonical = snapshot.encode().unwrap();
    assert_eq!(FormatSnapshot::decode_stored(&canonical), Some(snapshot));
    let snapshot = FormatSnapshot::decode_stored(&canonical).unwrap();
    let graph = snapshot.graph().unwrap();
    let findings = |subject| {
        graph
            .graph()
            .observations
            .iter()
            .filter(|o| o.subject_id == subject)
            .map(|o| (o.method, o.rule_id.as_str()))
            .collect::<Vec<_>>()
    };
    assert!(matches!(
        graph.node("source.formats"),
        Some(Node::Source {
            source_type: SourceType::Filesystem,
            ..
        })
    ));
    let filename_rule = format!("profile.v{PROFILE_REGISTRY_VERSION}.keepass");
    assert!(findings("sample.00").contains(&(Method::Filename, filename_rule.as_str())));
    let format_rule = format!("format.v{RULE_VERSION}.json-object");
    assert!(findings("sample.00").contains(&(Method::SyntheticTest, format_rule.as_str())));
    assert!(findings("sample.01")
        .iter()
        .all(|(method, _)| *method == Method::SyntheticTest));
    assert!(findings("sample.01").contains(&(Method::SyntheticTest, format_rule.as_str())));
    assert!(graph.has_incomplete_coverage());
    assert!(graph.graph().relationships.is_empty());
    let run = RunId::parse("test").unwrap();
    let summary = FormatSnapshot::stored_summary(&run, &canonical)
        .unwrap()
        .filename
        .unwrap();
    assert_eq!(summary.profiled, 2);
    assert_eq!(summary.field_hints_without_profile, 1);
}

#[test]
fn ssh_observations_require_rule_version_nine_and_preserve_saved_version_eight() {
    let mut stored = serde_json::to_value(mixed()).unwrap();
    stored["rule_version"] = json!(8);
    let old = FormatSnapshot::decode(&serde_json::to_vec(&stored).unwrap()).unwrap();
    assert!(old
        .graph()
        .unwrap()
        .graph()
        .observations
        .iter()
        .any(|o| o.rule_id == "format.v8.json-object"));

    for (wire, label, format) in [
        ("ssh_public_keys", "ssh-public-keys", Format::SshPublicKeys),
        (
            "ssh_authorized_keys",
            "ssh-authorized-keys",
            Format::SshAuthorizedKeys,
        ),
    ] {
        let mut sample = stored.clone();
        sample["samples"][2] = json!([wire, false]);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&sample).unwrap()).is_none());
        assert!(FormatEvidence::from_rule_id(&format!("format.v8.{label}")).is_none());

        sample["rule_version"] = json!(9);
        let snapshot = FormatSnapshot::decode(&serde_json::to_vec(&sample).unwrap()).unwrap();
        assert_eq!(
            FormatSnapshot::decode_stored(&snapshot.encode().unwrap()),
            Some(snapshot)
        );
        assert_eq!(
            FormatEvidence::from_rule_id(&format!("format.v9.{label}")),
            Some(FormatEvidence::Detected(format)),
        );

        sample["samples"][2] = json!([wire, true]);
        sample["credential_value_kinds"][2] = json!(4);
        assert!(FormatSnapshot::decode(&serde_json::to_vec(&sample).unwrap()).is_none());
    }
}

#[test]
fn profile_evidence_is_closed_and_stays_within_the_existing_report_budget() {
    let snapshot = mixed();
    let value = serde_json::to_value(snapshot).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/rule_version", json!(7)),
        ("/filename", Value::Null),
        ("/filename", json!([2, ["keepass", null, "ssh-config"]])),
        ("/filename/profiles", json!(["keepass", null])),
        ("/filename/profiles/0", json!("SYNTHETIC-PATH")),
        ("/filename/registry_version", json!(1)),
        (
            "/filename/registry_version",
            json!(PROFILE_REGISTRY_VERSION + 1),
        ),
    ] {
        let mut candidate = value.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut invalid = value;
    invalid["filename"]["path"] = json!("SYNTHETIC-PATH");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    invalid.as_object_mut().unwrap().remove("filename");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    let longest_time = format!("2026-03-01T00:00:00.{}Z", "0".repeat(43));
    assert_eq!(longest_time.len(), 64);
    let dense = FormatSnapshot::with_credential_values(
        &longest_time,
        vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 64],
        Some(FormatTreeCoverage {
            entries_visited: 256,
            files_classified: 64,
            skipped_oversized: 100,
            skipped_sample_limit: 92,
        }),
    )
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::StructuredConfig); 64],
    )
    .unwrap();
    let bytes = dense.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES, "{}", bytes.len());
    assert_eq!(FormatSnapshot::decode_stored(&bytes), Some(dense));
}

#[test]
fn prefix_snapshot_requires_closed_header_evidence_bound_to_valid_positions() {
    let timestamp = format!("2026-03-01T00:00:00.{}Z", "0".repeat(43));
    let snapshot = FormatSnapshot::with_prefix_samples(
        &timestamp,
        vec![(Format::OpenPgpSecretKeyHeader, Default::default()); 64],
        Some(FormatTreeCoverage {
            entries_visited: 256,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 192,
        }),
        (0..64).collect(),
    )
    .unwrap()
    .with_filename_profiles(
        PROFILE_REGISTRY_VERSION,
        vec![Some(Profile::StructuredConfig); 64],
    )
    .unwrap();
    let bytes = snapshot.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(
        FormatSnapshot::decode_stored(&bytes).as_ref(),
        Some(&snapshot)
    );
    let graph = snapshot.graph().unwrap();
    assert_eq!(
        graph
            .graph()
            .observations
            .iter()
            .filter(|o| {
                FormatEvidence::from_rule_id(&o.rule_id) == Some(FormatEvidence::PrefixSample)
            })
            .count(),
        64
    );
    assert!(FormatEvidence::from_rule_id("format.v9.prefix-sample").is_none());
    let value = serde_json::to_value(snapshot).unwrap();
    let mut legacy = value.clone();
    legacy["rule_version"] = json!(10);
    let legacy = FormatSnapshot::decode(&serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(legacy
        .graph()
        .unwrap()
        .graph()
        .observations
        .iter()
        .any(|o| o.rule_id == "format.v10.prefix-sample"));
    assert_eq!(
        FormatSnapshot::decode_stored(&legacy.encode().unwrap()),
        Some(legacy)
    );
    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/rule_version", json!(9)),
        ("/prefix_mask", Value::Null),
        ("/prefix_mask", json!("0000000000000000")),
        ("/prefix_mask", json!("ffff")),
        ("/prefix_mask", json!("FFFFFFFFFFFFFFFF")),
        ("/prefix_mask", json!(1)),
        ("/credential_value_kinds", json!("G")),
        ("/credential_value_kinds", json!("0")),
        ("/credential_value_kinds", json!(vec![0; 64])),
        ("/samples/0", json!(["json_object", false])),
        ("/samples/0", json!(["kdbx_header", true])),
        ("/tree_coverage/skipped_oversized", json!(1)),
    ] {
        let mut candidate = value.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut unknown = value;
    unknown["prefix_mask"] = json!("0000000000000002");
    unknown["samples"][0] = json!(["unrecognized_header", false]);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&unknown).unwrap()).is_none());
    let mut invalid_position = unknown;
    invalid_position["samples"] = json!([["unrecognized_header", false]]);
    invalid_position["filename"]["profiles"] = json!([null]);
    invalid_position["tree_coverage"]["files_classified"] = json!(1);
    invalid_position["tree_coverage"]["skipped_sample_limit"] = json!(0);
    invalid_position["credential_value_kinds"] = json!("0");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&invalid_position).unwrap()).is_none());
    invalid_position["prefix_mask"] = json!("0000000000000001");
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&invalid_position).unwrap()).is_some());
}
