use super::{invoke, refused, result, ssh_pair_source, Cluster, Value, FIXTURE};
use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            ssh_config_files::{FileDeclaration, FileRole, Scope, ScopeKind, SshConfigFiles},
            transfer::Source as ConfigurationSource,
            FileReference, FormatLineage, RecordedFormatSources,
        },
        CredentialValueKind, Format, FormatSnapshot,
    },
    scan_lineage::ScanLineage,
    ssh::{
        certificate::CertificateKind,
        configuration as ssh_configuration, known_hosts,
        workloads::{
            transfer::{PairSource, Source},
            Review, MAX_REVIEW_REQUEST_BYTES,
        },
        Algorithm, HostEvidence, HostRole, InputKind, KeyObservation, RecordedSshSources, SshFile,
        SshSnapshot,
    },
};
use serde_json::json;

#[test]
fn compares_ssh_configurations_only_with_the_immutable_pair_sources() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0009_ssh.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../../migrations/postgres/0032_format_lineage_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let (scans, [earlier, later], pair) = ssh_pair_source::records();
    let stored = json!({"stored":true});
    for (id, scan) in [("71", &scans[0]), ("72", &scans[1]), ("73", &scans[1])] {
        assert_eq!(
            result(invoke(
                &pg,
                "put-scan",
                id,
                &serde_json::to_vec(scan).unwrap()
            )),
            stored
        );
    }
    let mut different = serde_json::to_value(&scans[1]).unwrap();
    different["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "74",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    let pair_bytes = pair.encode().unwrap();
    let pair_source = |ids| {
        PairSource::new(
            ids,
            scans.clone(),
            SshSnapshot::decode(&pair_bytes).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let source = pair_source([71, 72]);
    let alternate = pair_source([71, 73]);
    let put = |run, frame: &[u8]| invoke(&pg, "put-ssh-pair-source", run, frame);
    let compare = |run, body: &[u8]| invoke(&pg, "compare-ssh-config-known-hosts", run, body);
    let request = br#"{"schema_version":1,"later_configuration_run":502,"key_pair_run":601}"#;
    refused(put("601", &source));
    refused(invoke(&pg, "get-ssh", "601", b""));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0038_ssh_pair_source.sql"
    )));

    let mut malformed: Value = serde_json::from_slice(&source).unwrap();
    malformed["later_scan_run"] = json!(71);
    refused(put("601", &serde_json::to_vec(&malformed).unwrap()));
    let mut swapped: Value = serde_json::from_slice(&source).unwrap();
    swapped["earlier_scan"] = serde_json::to_value(&scans[1]).unwrap();
    swapped["later_scan"] = serde_json::to_value(&scans[0]).unwrap();
    refused(put("601", &serde_json::to_vec(&swapped).unwrap()));
    refused(put("601", &pair_source([71, 74])));
    refused(invoke(&pg, "get-ssh", "601", b""));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_pair_source_v1 ADD CONSTRAINT fixture_limit CHECK (run_id <> 601)"));
    refused(put("601", &source));
    refused(invoke(&pg, "get-ssh", "601", b""));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_pair_source_v1 DROP CONSTRAINT fixture_limit"));

    let equivalent = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("601", &source));
        let b = scope.spawn(|| put("601", &source));
        [a.join().unwrap(), b.join().unwrap()]
    });
    for output in equivalent {
        assert_eq!(result(output), stored);
    }
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("602", &source));
        let b = scope.spawn(|| put("602", &alternate));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_ne!(a.status.success(), b.status.success());
    let (accepted, rejected, later_scan_id) = if a.status.success() {
        (a, b, 72)
    } else {
        (b, a, 73)
    };
    assert_eq!(result(accepted), stored);
    refused(rejected);
    refused(put("601", &alternate));
    assert_eq!(result(invoke(&pg, "put-ssh", "603", &pair_bytes)), stored);

    let later_bytes = later.encode().unwrap();
    let earlier_bytes = earlier.encode().unwrap();
    for (id, scan_run, scan, configuration) in [
        ("501", 71, &scans[0], &earlier_bytes),
        ("502", 72, &scans[1], &later_bytes),
        ("503", 73, &scans[1], &later_bytes),
    ] {
        let record = ConfigurationSource::new(
            scan_run,
            scan.clone(),
            FormatLineage::decode(configuration).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-format-lineage-source",
                id,
                &record.encode().unwrap()
            )),
            stored
        );
    }
    refused(compare(
        "502",
        br#"{"schema_version":1,"later_configuration_run":501,"key_pair_run":601}"#,
    ));
    refused(compare(
        "501",
        br#"{"schema_version":1,"later_configuration_run":503,"key_pair_run":601}"#,
    ));
    refused(compare(
        "501",
        br#"{"schema_version":1,"later_configuration_run":502,"key_pair_run":603}"#,
    ));
    refused(compare("501", br#"{"schema_version":1,"later_configuration_run":502,"key_pair_run":601,"key_pair_run":601}"#));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_pair_source_v1 DROP CONSTRAINT ssh_pair_source_v1_later_scan_run_id_fkey"));
    refused(compare("501", request));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_pair_source_v1 ADD FOREIGN KEY (later_scan_run_id) REFERENCES ds_private.scan_v1(run_id)"));
    assert!(pg.sql("GRANT UPDATE ON ds_private.ssh_pair_source_v1 TO ds_coverage"));
    refused(compare("501", request));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.ssh_pair_source_v1 FROM ds_coverage"));

    let expected = known_hosts::comparison::Comparison::new(earlier, later, pair).unwrap();
    let replay = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        known_hosts::comparison::Comparison::decode(&output.stdout).unwrap()
    };
    assert_eq!(replay(compare("501", request)), expected);
    let winning_configuration = if later_scan_id == 72 { 502 } else { 503 };
    let contest_request = json!({"schema_version":1,"later_configuration_run":winning_configuration,"key_pair_run":602});
    assert_eq!(
        replay(compare(
            "501",
            &serde_json::to_vec(&contest_request).unwrap()
        )),
        expected
    );
}

#[test]
fn ssh_configuration_reviews_require_the_same_registered_scan_and_inventory_kind() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0009_ssh.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../../migrations/postgres/0030_ssh_source.sql"),
        include_str!("../../../../migrations/postgres/0032_format_lineage_source.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    let capture = Capture {
        sequence: 17,
        completed_at: "2023-11-14T22:13:21Z".into(),
        complete: true,
        profile_registry_version: 2,
        candidates: 2,
    };
    let format = FormatSnapshot::with_credential_values(
        "2023-11-14T22:13:23Z",
        vec![
            (
                Format::SshClientConfig,
                CredentialValueKind::Reference.into(),
            ),
            (Format::SshKnownHosts, Default::default()),
        ],
        None,
    )
    .unwrap();
    let configuration = FormatLineage::from_ssh_config_files(
        format,
        SshConfigFiles {
            scopes: vec![Scope {
                kind: ScopeKind::Global,
                files: vec![
                    FileDeclaration {
                        role: FileRole::GlobalKnownHosts,
                        file: FileReference::Selected { occurrence: 1 },
                    },
                    FileDeclaration {
                        role: FileRole::Certificate,
                        file: FileReference::Selected { occurrence: 1 },
                    },
                ],
                deferred_includes: 0,
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let inventory = SshSnapshot::known_hosts(
        "2023-11-14T22:13:24Z",
        vec![KeyObservation {
            key: 0,
            algorithm: Algorithm::Ed25519,
            options_present: false,
        }],
        vec![HostEvidence(HostRole::Revoked, true)],
    )
    .unwrap()
    .with_recorded_sources(RecordedSshSources {
        capture: capture.clone(),
        files: vec![SshFile {
            ordinal: 0,
            lines: vec![2],
        }],
    })
    .unwrap();
    let scan_bytes = serde_json::to_vec(&scan).unwrap();
    for scan_run in ["71", "72"] {
        assert_eq!(
            result(invoke(&pg, "put-scan", scan_run, &scan_bytes)),
            json!({"stored":true})
        );
    }
    let configuration_bytes = configuration.encode().unwrap();
    let inventory_bytes = inventory.encode().unwrap();
    let source = ConfigurationSource::new(71, scan.clone(), configuration).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "501",
            &source.encode().unwrap()
        )),
        json!({"stored":true})
    );
    for (run, scan_run) in [("601", 71), ("602", 72)] {
        let source = Source::new(
            scan_run,
            scan.clone(),
            SshSnapshot::decode(&inventory_bytes).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-ssh-source",
                run,
                &source.encode().unwrap()
            )),
            json!({"stored":true})
        );
    }
    assert_eq!(
        result(invoke(&pg, "put-ssh", "603", &inventory_bytes)),
        json!({"stored":true})
    );
    let review = |body: &[u8]| invoke(&pg, "review-ssh-config-known-hosts", "501", body);
    refused(review(br#"{"schema_version":1,"inventory_run":602}"#));
    refused(review(br#"{"schema_version":1,"inventory_run":603}"#));
    refused(review(
        br#"{"schema_version":1,"inventory_run":601,"inventory_run":601}"#,
    ));
    refused(review(br#"{"schema_version":1,"inventory_run":0}"#));

    let expected = known_hosts::Review::new(
        FormatLineage::decode(&configuration_bytes).unwrap(),
        inventory,
    )
    .unwrap();
    let frame = review(br#"{"schema_version":1,"inventory_run":601}"#);
    assert!(
        frame.status.success() && frame.stderr.is_empty(),
        "{frame:?}"
    );
    assert_eq!(known_hosts::Review::decode(&frame.stdout), Some(expected));

    let certificates = SshSnapshot::certificates(
        "2023-11-14T22:13:25Z",
        vec![(Algorithm::Ed25519, CertificateKind::User, 1, u64::MAX).into()],
        vec![0],
    )
    .unwrap()
    .with_recorded_sources(RecordedSshSources {
        capture,
        files: vec![SshFile {
            ordinal: 0,
            lines: vec![3],
        }],
    })
    .unwrap();
    let certificate_bytes = certificates.encode().unwrap();
    for (run, scan_run) in [("604", 71), ("605", 72)] {
        let source = Source::new(
            scan_run,
            scan.clone(),
            SshSnapshot::decode(&certificate_bytes).unwrap(),
        )
        .unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-ssh-source",
                run,
                &source.encode().unwrap()
            )),
            json!({"stored":true})
        );
    }
    assert_eq!(
        result(invoke(&pg, "put-ssh", "606", &certificate_bytes)),
        json!({"stored":true})
    );
    let review_certificates = |inventory| {
        invoke(
            &pg,
            "review-ssh-config-certificates",
            "501",
            &serde_json::to_vec(&json!({"schema_version":1,"inventory_run":inventory})).unwrap(),
        )
    };
    for run in [601, 605, 606] {
        refused(review_certificates(run));
    }
    refused(review(br#"{"schema_version":1,"inventory_run":604}"#));
    let kind = ssh_configuration::Kind::Certificates;
    let expected = ssh_configuration::Review::new_for(
        kind,
        FormatLineage::decode(&configuration_bytes).unwrap(),
        certificates,
    )
    .unwrap();
    let frame = review_certificates(604);
    assert!(
        frame.status.success() && frame.stderr.is_empty(),
        "{frame:?}"
    );
    assert_eq!(
        ssh_configuration::Review::decode_for(kind, &frame.stdout),
        Some(expected)
    );
}

#[test]
fn ssh_workload_review_replays_bound_scans_and_receipts() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0009_ssh.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let lineage = ScanLineage::decode(FIXTURE).unwrap();
    let entry = KeyObservation {
        key: 0,
        algorithm: Algorithm::Ed25519,
        options_present: true,
    };
    let inventory = SshSnapshot::new(
        "2023-11-14T22:13:23Z",
        InputKind::AuthorizedKeys,
        vec![entry; 2],
    )
    .unwrap()
    .with_recorded_sources(RecordedSshSources {
        capture: Capture {
            sequence: 17,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
        files: vec![
            SshFile {
                ordinal: 0,
                lines: vec![2],
            },
            SshFile {
                ordinal: 1,
                lines: vec![1],
            },
        ],
    })
    .unwrap();
    let bytes = inventory.encode().unwrap();
    let source = |run| {
        Source::new(
            run,
            lineage.scan().clone(),
            SshSnapshot::decode(&bytes).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let put = |run, frame: &[u8]| invoke(&pg, "put-ssh-source", run, frame);
    let get = |run| invoke(&pg, "get-ssh", run, b"");
    let query = |run, query: Value| {
        invoke(
            &pg,
            "review-ssh-workloads",
            run,
            &serde_json::to_vec(&query).unwrap(),
        )
    };
    let replay = |out: std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        Review::decode(&out.stdout).unwrap()
    };
    let stored = json!({"stored":true});
    let current = json!({"schema_version":1});
    assert_eq!(result(invoke(&pg, "put-lineage", "71", FIXTURE)), stored);
    refused(put("501", &source(71)));
    refused(get("501"));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0030_ssh_source.sql"
    )));
    let mut different: Value = serde_json::from_slice(FIXTURE).unwrap();
    different["scan"]["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage",
            "72",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    refused(put("501", &source(72)));
    refused(get("501"));
    let mut invalid: Value = serde_json::from_slice(&source(71)).unwrap();
    invalid["inventory"]["comment"] = json!("CANARY");
    refused(put("501", &serde_json::to_vec(&invalid).unwrap()));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_source_v1 ADD CONSTRAINT fixture_limit CHECK(scan_run_id <> 71)"));
    refused(put("501", &source(71)));
    refused(get("501"));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_source_v1 DROP CONSTRAINT fixture_limit"));
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| put("501", &source(71)));
        let b = scope.spawn(|| put("501", &source(71)));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(result(a), stored);
    assert_eq!(result(b), stored);
    let record: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(result(get("501")), record);
    assert_eq!(result(invoke(&pg, "put-lineage", "73", FIXTURE)), stored);
    refused(put("501", &source(73)));
    assert_eq!(result(invoke(&pg, "put-ssh", "502", &bytes)), stored);
    refused(query("502", current.clone()));

    let before = replay(query("501", current.clone()));
    assert_eq!(
        before.report().unwrap().potential_workloads_by_key["key.00"].len(),
        0
    );
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "71", b"")),
        json!({"sequence":1})
    );
    let review = replay(query("501", current.clone()));
    let report = review.report().unwrap();
    assert_eq!(report.capture.sequence, 17);
    assert_eq!(
        report.potential_workloads_by_key["key.00"]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [7]
    );
    assert_eq!(report.files[0].declarations.not_yet_effective, 1);
    assert!(report.files[1].declarations.active.is_empty());
    assert_eq!(
        report.files[0].entries[0].recorded_position.unwrap().line,
        2
    );
    assert_eq!(
        replay(query(
            "501",
            json!({"schema_version":1,"references_through":0})
        )),
        before
    );
    let later = replay(query(
        "501",
        json!({"schema_version":1,"effective_at":"2023-11-14T22:13:25Z"}),
    ));
    assert_eq!(
        later.report().unwrap().potential_workloads_by_key["key.00"]
            .iter()
            .copied()
            .collect::<Vec<_>>(),
        [9]
    );
    for invalid in [
        json!({"schema_version":1,"known_at":"2023-11-14T22:13:22Z"}),
        json!({"schema_version":1,"references_through":2}),
        json!({"schema_version":1,"command":"CANARY"}),
    ] {
        refused(query("501", invalid));
    }
    refused(invoke(
        &pg,
        "review-ssh-workloads",
        "501",
        &[b' '; MAX_REVIEW_REQUEST_BYTES + 1],
    ));
    assert!(pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.ssh_source_v1 TO ds_coverage"));
    refused(query("501", current.clone()));
    assert!(pg.sql("REVOKE UPDATE(scan_run_id) ON ds_private.ssh_source_v1 FROM ds_coverage"));
    assert!(pg.sql(
        "ALTER TABLE ds_private.ssh_source_v1 DROP CONSTRAINT ssh_source_v1_scan_run_id_fkey"
    ));
    refused(query("501", current.clone()));
    assert!(pg.sql("ALTER TABLE ds_private.ssh_source_v1 ADD FOREIGN KEY (scan_run_id) REFERENCES ds_private.scan_v1(run_id)"));
    assert_eq!(replay(query("501", current)), review);
}
