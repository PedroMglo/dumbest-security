use super::{invoke, refused, result, Cluster, Value, FIXTURE};
use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            apache_auth_files::Scope,
            apache_auth_workloads, aws_profile_workloads,
            aws_profiles::{AwsProfiles, ProfileSection, SourceProfile},
            cargo_registry_workloads,
            git_credential_files::{self, GitCredentialFiles, Helper},
            git_credential_workloads,
            gradle_files::GradleFiles,
            gradle_workloads,
            kubeconfig_files::{
                ClusterFiles, ContextFiles, EntryReference, FileSetting, KubeconfigFiles,
            },
            kubeconfig_workloads,
            maven_files::{MavenServerFiles, ServerKey},
            maven_workloads,
            npm_registry::{FileReference, NpmRegistryFiles, RegistryFiles},
            npm_workloads::Review,
            pip_tls_files::{PipSection, PipTlsFiles, PipTlsSettings},
            pip_tls_workloads,
            transfer::Source,
            FormatLineage, RecordedFormatSources,
        },
        CredentialValueKind, CredentialValueKinds, Format, FormatSnapshot,
    },
    scan_lineage::ScanLineage,
    snapshot::Snapshot,
};
use serde_json::json;

#[test]
fn records_one_exact_scan_binding_for_format_lineage() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../../migrations/postgres/0018_workload_receipts.sql"),
        include_str!("../../../../migrations/postgres/0021_format_lineage.sql"),
    ] {
        assert!(pg.sql(migration));
    }

    let scan = ScanLineage::decode(FIXTURE).unwrap().scan().clone();
    let lineage = FormatLineage::from_npm_registry_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (
                    Format::NpmRegistryAuth,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::CertificateArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        NpmRegistryFiles {
            registries: vec![RegistryFiles {
                certfile: Some(FileReference::Selected { occurrence: 1 }),
                keyfile: None,
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: Capture {
            sequence: 17,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
        ordinals: vec![1, 0],
    })
    .unwrap();
    let stored = json!({"stored":true});
    let bytes = lineage.encode().unwrap();
    let source = |scan_run| {
        Source::new(
            scan_run,
            scan.clone(),
            FormatLineage::decode(&bytes).unwrap(),
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let put = |body: &[u8]| invoke(&pg, "put-format-lineage-source", "501", body);
    let get = || invoke(&pg, "get-format-lineage-source", "501", b"");
    let no_report = || {
        refused(invoke(&pg, "get-format", "501", b""));
        refused(invoke(&pg, "get-format-lineage", "501", b""));
        refused(get());
    };
    let original = serde_json::to_vec(&scan).unwrap();
    assert_eq!(result(invoke(&pg, "put-scan", "71", &original)), stored);
    refused(put(&source(71)));
    no_report();
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0032_format_lineage_source.sql"
    )));

    let mut different = serde_json::to_value(&scan).unwrap();
    assert_ne!(different["profiles"][0], "ssh-public");
    different["profiles"][0] = json!("ssh-public");
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "72",
            &serde_json::to_vec(&different).unwrap()
        )),
        stored
    );
    refused(put(&source(72)));
    refused(put(&source(99)));
    let mut malformed: Value = serde_json::from_slice(&source(71)).unwrap();
    malformed["scan"]["path"] = json!("CANARY");
    refused(put(&serde_json::to_vec(&malformed).unwrap()));
    assert!(pg.sql("ALTER TABLE ds_private.format_lineage_source_v1 ADD CONSTRAINT fixture_limit CHECK(scan_run_id <> 71)"));
    refused(put(&source(71)));
    no_report();
    assert!(pg.sql("ALTER TABLE ds_private.format_lineage_source_v1 DROP CONSTRAINT fixture_limit"));

    let frame = source(71);
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| put(&frame));
        let second = scope.spawn(|| put(&frame));
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(result(first), stored);
    assert_eq!(result(second), stored);
    let expected: Value = serde_json::from_slice(&frame).unwrap();
    assert_eq!(result(get()), expected);
    assert_eq!(
        result(invoke(&pg, "get-format-lineage", "501", b"")),
        expected["lineage"]
    );
    assert_eq!(result(invoke(&pg, "put-scan", "73", &original)), stored);
    refused(put(&source(73)));
    assert_eq!(result(get()), expected);

    use ds_domain::formats::lineage::cargo_registry::{CargoRegistrySources, CredentialFile};
    let binding = lineage.recorded_sources().unwrap();
    let cargo_lineage = |observed, capture, ordinals| {
        FormatLineage::from_cargo_registry(
            FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (Format::Toml, Default::default()),
                    (
                        Format::CargoRegistryCredentials,
                        CredentialValueKind::Literal.into(),
                    ),
                ],
                None,
            )
            .unwrap(),
            CargoRegistrySources {
                unmatched: 1,
                ambiguous: 1,
                files: vec![CredentialFile {
                    position: 1,
                    empty_tokens: 0,
                    literal_tokens: 1,
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources { capture, ordinals })
        .unwrap()
    };
    let cargo = cargo_lineage(
        "2023-11-14T22:13:23Z",
        binding.capture.clone(),
        binding.ordinals.clone(),
    );
    let cargo = Source::new(71, scan.clone(), cargo).unwrap();
    let encoded = cargo.encode().unwrap();
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, "put-format-lineage-source", "520", &encoded)),
            stored
        );
    }
    let reopened = invoke(&pg, "get-format-lineage-source", "520", b"");
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(Source::decode(&reopened.stdout), Some(cargo));
    let review_cargo = |body: &[u8]| invoke(&pg, "review-cargo-registry-workloads", "520", body);
    let zero = br#"{"schema_version":1,"references_through":0}"#;
    let before = result(review_cargo(zero));
    assert_eq!(before["references"]["summary"]["receipt"], Value::Null);

    assert!(
        pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.format_lineage_source_v1 TO ds_coverage")
    );
    refused(get());
    assert!(pg
        .sql("REVOKE UPDATE(scan_run_id) ON ds_private.format_lineage_source_v1 FROM ds_coverage"));
    assert!(pg.sql("ALTER TABLE ds_private.format_lineage_source_v1 DROP CONSTRAINT format_lineage_source_v1_scan_run_id_fkey"));
    refused(get());
    assert!(pg.sql("ALTER TABLE ds_private.format_lineage_source_v1 ADD FOREIGN KEY (scan_run_id) REFERENCES ds_private.scan_v1(run_id)"));
    assert_eq!(result(get()), expected);

    let recorded = lineage.recorded_sources().unwrap();
    let kubeconfig = FormatLineage::from_kubeconfig_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (Format::Kubeconfig, CredentialValueKind::Reference.into()),
                (Format::CertificateArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        KubeconfigFiles {
            clusters: vec![ClusterFiles {
                authority: Some(FileSetting::File {
                    binding: FileReference::Selected { occurrence: 1 },
                }),
            }],
            users: vec![],
            contexts: vec![ContextFiles {
                cluster: EntryReference::Linked { entry: 0 },
                user: EntryReference::Unset {},
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: recorded.ordinals.clone(),
    })
    .unwrap();
    let kubeconfig = Source::new(71, scan.clone(), kubeconfig)
        .unwrap()
        .encode()
        .unwrap();
    let expected_kubeconfig: Value = serde_json::from_slice(&kubeconfig).unwrap();
    assert_eq!(expected_kubeconfig["lineage"]["schema_version"], 12);
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, "put-format-lineage-source", "502", &kubeconfig)),
            stored
        );
    }
    assert_eq!(
        result(invoke(&pg, "get-format-lineage-source", "502", b"")),
        expected_kubeconfig
    );
    let mut raw_path = expected_kubeconfig;
    raw_path["lineage"]["kubeconfig_files"]["clusters"][0]["authority"]["path"] = json!("CANARY");
    refused(invoke(
        &pg,
        "put-format-lineage-source",
        "503",
        &serde_json::to_vec(&raw_path).unwrap(),
    ));

    let review = |body: Value| {
        invoke(
            &pg,
            "review-npm-workloads",
            "501",
            &serde_json::to_vec(&body).unwrap(),
        )
    };
    let replay = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        Review::decode(&output.stdout).unwrap()
    };
    for (run, sequence) in [("73", 1), ("71", 2)] {
        assert_eq!(result(invoke(&pg, "put-lineage", run, FIXTURE)), stored);
        assert_eq!(
            result(invoke(&pg, "attach-workload-references", run, b"")),
            json!({"sequence":sequence})
        );
    }
    assert_eq!(result(review_cargo(zero)), before);
    let earlier = result(review_cargo(
        br#"{"schema_version":1,"references_through":1}"#,
    ));
    assert_eq!(earlier["references"]["summary"]["receipt"], Value::Null);
    let pinned = review_cargo(br#"{"schema_version":1,"references_through":2}"#);
    assert!(pinned.status.success(), "{pinned:?}");
    let cargo_review =
        ds_domain::formats::lineage::cargo_registry_workloads::Review::decode(&pinned.stdout)
            .unwrap();
    let report = cargo_review.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert!(report.files[0].declarations.active.is_empty());
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    let old = replay(review(json!({"schema_version":1,"references_through":1})));
    assert_eq!(old.report().unwrap().reference_coverage.receipt, None);
    let current = replay(review(json!({"schema_version":1})));
    let report = current.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.capture.sequence, 17);
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert_eq!(report.files[1].declarations.not_yet_effective, 1);
    assert!(current.graph().is_some());
    refused(review(json!({"schema_version":1,"references_through":3})));
    refused(review(json!({"schema_version":1,"path":"CANARY"})));

    let apache_source = crate::apache_auth_source::source(71).encode().unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "522",
            &apache_source
        )),
        stored
    );
    let apache_review =
        |id, request: &[u8]| invoke(&pg, "review-apache-auth-workloads", id, request);
    let read_apache = |request| {
        let output = apache_review("522", request);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        apache_auth_workloads::Review::decode(&output.stdout).unwrap()
    };
    let before = read_apache(br#"{"schema_version":1,"references_through":1}"#);
    assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
    let pinned = read_apache(br#"{"schema_version":1,"references_through":2}"#);
    let report = pinned.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files.len(), 2);
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].scope, Scope::Directory);
    assert_eq!(report.files[1].settings[1].scope, Scope::Conditional);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    let later = read_apache(
        br#"{"schema_version":1,"references_through":2,"effective_at":"2023-11-14T22:13:25Z"}"#,
    );
    assert_eq!(
        later.report().unwrap().files[1].declarations.active[0].workload(),
        9
    );
    assert!(pinned.graph().is_some());
    refused(apache_review("501", br#"{"schema_version":1}"#));
    refused(apache_review(
        "522",
        br#"{"schema_version":1,"references_through":3}"#,
    ));

    let mut git_config_kinds = CredentialValueKinds::from(CredentialValueKind::Reference);
    git_config_kinds |= CredentialValueKind::Literal.into();
    let git = FormatLineage::from_git_credential_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (Format::GitCredentialConfig, git_config_kinds),
                (
                    Format::HttpCredentialUrlList,
                    CredentialValueKind::Literal.into(),
                ),
            ],
            None,
        )
        .unwrap(),
        GitCredentialFiles {
            includes_declared: true,
            declarations: vec![git_credential_files::Declaration {
                scope: git_credential_files::Scope::UrlScoped,
                helper: Helper::Store {
                    file: FileReference::Selected { occurrence: 1 },
                },
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let git = Source::new(71, scan.clone(), git)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-format-lineage-source", "523", &git)),
        stored
    );
    let exported = invoke(&pg, "get-format-lineage-source", "523", b"");
    assert!(exported.status.success(), "{exported:?}");
    let git_source = Source::decode(&exported.stdout).unwrap();
    let settings = git_source.lineage().format().sample_evidence(0).unwrap();
    assert!(settings.observations.contains(&"credential-value-literal"));
    assert!(settings
        .observations
        .contains(&"credential-value-reference"));
    let output = invoke(
        &pg,
        "review-git-credential-workloads",
        "523",
        br#"{"schema_version":1,"references_through":2}"#,
    );
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let review = git_credential_workloads::Review::decode(&output.stdout).unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[0].ordinal, 1);
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(review.graph().is_some());
    refused(invoke(
        &pg,
        "review-git-credential-workloads",
        "522",
        br#"{"schema_version":1}"#,
    ));

    use ds_domain::formats::lineage::{
        ansible_vault_files::{self, AnsibleVaultFiles, Origin},
        ansible_vault_workloads,
    };
    let ansible = FormatLineage::from_ansible_vault_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (
                    Format::AnsibleVaultConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::OtherText, Default::default()),
            ],
            None,
        )
        .unwrap(),
        AnsibleVaultFiles {
            declarations: vec![ansible_vault_files::Declaration {
                origin: Origin::DefaultPasswordFile,
                source: FileReference::Selected { occurrence: 1 },
                vaults: Vec::new(),
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let ansible = Source::new(71, scan.clone(), ansible)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-format-lineage-source", "524", &ansible)),
        stored
    );
    let output = invoke(
        &pg,
        "review-ansible-vault-workloads",
        "524",
        br#"{"schema_version":1,"references_through":2}"#,
    );
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let review = ansible_vault_workloads::Review::decode(&output.stdout).unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].role, "password-source");
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(review.graph().is_some());

    let vault_yaml = FormatLineage::from_ansible_vault_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (
                    Format::AnsibleVaultConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::AnsibleVaultYaml, Default::default()),
            ],
            None,
        )
        .unwrap(),
        AnsibleVaultFiles {
            declarations: vec![ansible_vault_files::Declaration {
                origin: Origin::VaultIdentity,
                source: FileReference::Deferred {},
                vaults: vec![1],
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let vault_source = Source::new(71, scan.clone(), vault_yaml).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "526",
            &vault_source.encode().unwrap()
        )),
        stored
    );
    let reopened = invoke(&pg, "get-format-lineage-source", "526", b"");
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(
        Source::decode(&reopened.stdout).unwrap().lineage(),
        vault_source.lineage()
    );
    let output = invoke(
        &pg,
        "review-ansible-vault-workloads",
        "526",
        br#"{"schema_version":1,"references_through":2}"#,
    );
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let review = ansible_vault_workloads::Review::decode(&output.stdout).unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].role, "vault-yaml");
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);

    use ds_domain::formats::lineage::{
        ssh_config_files::{
            FileDeclaration, FileRole, Scope as SshScope, ScopeKind, SshConfigFiles,
        },
        ssh_config_workloads,
    };
    let ssh = FormatLineage::from_ssh_config_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (
                    Format::SshClientConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::OpensshEncryptedPrivateKey, Default::default()),
            ],
            None,
        )
        .unwrap(),
        SshConfigFiles {
            scopes: vec![SshScope {
                kind: ScopeKind::Global,
                files: vec![FileDeclaration {
                    role: FileRole::Identity,
                    file: FileReference::Selected { occurrence: 1 },
                }],
                deferred_includes: 0,
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let ssh = Source::new(71, scan.clone(), ssh)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-format-lineage-source", "525", &ssh)),
        stored
    );
    for (through, expected) in [(1, None), (2, Some(2))] {
        let request =
            serde_json::to_vec(&json!({"schema_version":1,"references_through":through})).unwrap();
        let output = invoke(&pg, "review-ssh-config-workloads", "525", &request);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let review = ssh_config_workloads::Review::decode(&output.stdout).unwrap();
        let report = review.report().unwrap();
        assert_eq!(report.reference_coverage.receipt, expected);
        assert_eq!(report.files[1].format, "openssh-encrypted-private-key");
        assert_eq!(report.files[1].review.ordinal, 0);
        assert_eq!(
            report.files[1].review.declarations.active.len(),
            usize::from(expected.is_some())
        );
        assert!(review.graph().is_some());
    }
    refused(invoke(
        &pg,
        "review-ssh-config-workloads",
        "524",
        br#"{"schema_version":1}"#,
    ));

    let kubeconfig_review = |run, body: Value| {
        invoke(
            &pg,
            "review-kubeconfig-workloads",
            run,
            &serde_json::to_vec(&body).unwrap(),
        )
    };
    let snapshot = |body| {
        let reply = kubeconfig_review("502", body);
        assert!(
            reply.status.success() && reply.stderr.is_empty(),
            "{reply:?}"
        );
        kubeconfig_workloads::Review::decode(&reply.stdout).unwrap()
    };
    let before = snapshot(json!({"schema_version":1,"references_through":1}));
    assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
    let current = snapshot(json!({"schema_version":1}));
    let report = current.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.capture.sequence, 17);
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].context, 1);
    assert_eq!(report.files[1].settings[0].role, "certificate-authority");
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert_eq!(report.files[1].declarations.not_yet_effective, 1);
    assert!(current.graph().is_some());
    refused(kubeconfig_review("501", json!({"schema_version":1})));
    refused(kubeconfig_review("503", json!({"schema_version":1})));
    refused(kubeconfig_review(
        "502",
        json!({"schema_version":1,"references_through":3}),
    ));
    refused(invoke(
        &pg,
        "review-npm-workloads",
        "502",
        br#"{"schema_version":1}"#,
    ));

    let maven = FormatLineage::from_maven_server_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (Format::MavenSettings, CredentialValueKind::Reference.into()),
                (Format::PrivateKeyArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        MavenServerFiles {
            servers: 2,
            keys: vec![ServerKey {
                server: 2,
                private_key: FileReference::Selected { occurrence: 1 },
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: recorded.ordinals.clone(),
    })
    .unwrap();
    let maven = Source::new(71, scan.clone(), maven)
        .unwrap()
        .encode()
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, "put-format-lineage-source", "504", &maven)),
            stored
        );
    }
    let exported = invoke(&pg, "get-format-lineage-source", "504", b"");
    assert!(exported.status.success(), "{exported:?}");
    assert_eq!(Source::decode(&exported.stdout), Source::decode(&maven));
    let early = invoke(
        &pg,
        "review-maven-workloads",
        "504",
        br#"{"schema_version":1,"references_through":1}"#,
    );
    assert!(early.status.success(), "{early:?}");
    let early = maven_workloads::Review::decode(&early.stdout).unwrap();
    assert_eq!(early.report().unwrap().reference_coverage.receipt, None);
    let review = invoke(
        &pg,
        "review-maven-workloads",
        "504",
        br#"{"schema_version":1}"#,
    );
    assert!(review.status.success(), "{review:?}");
    let review = maven_workloads::Review::decode(&review.stdout).unwrap();
    let report = review.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].server, 2);
    assert_eq!(report.files[1].settings[0].role, "private-key");
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(review.graph().is_some());
    refused(invoke(
        &pg,
        "review-kubeconfig-workloads",
        "504",
        br#"{"schema_version":1}"#,
    ));
    refused(invoke(
        &pg,
        "review-maven-workloads",
        "502",
        br#"{"schema_version":1}"#,
    ));

    let pip = FormatLineage::from_pip_tls_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (Format::PipIndexConfig, Default::default()),
                (Format::CertificateArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        PipTlsFiles {
            sections: vec![PipTlsSettings {
                section: PipSection::Install,
                cert: Some(FileReference::Selected { occurrence: 1 }),
                client_cert: Some(FileReference::Unselected {}),
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: recorded.ordinals.clone(),
    })
    .unwrap();
    let pip = Source::new(71, scan.clone(), pip)
        .unwrap()
        .encode()
        .unwrap();
    let expected_pip: Value = serde_json::from_slice(&pip).unwrap();
    assert_eq!(expected_pip["lineage"]["schema_version"], 16);
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, "put-format-lineage-source", "505", &pip)),
            stored,
        );
    }
    let exported = invoke(&pg, "get-format-lineage-source", "505", b"");
    assert!(exported.status.success(), "{exported:?}");
    assert_eq!(Source::decode(&exported.stdout), Source::decode(&pip));
    let mut invalid = expected_pip;
    invalid["lineage"]["pip_tls_files"]["sections"][0]["cert"]["path"] = json!("CANARY");
    refused(invoke(
        &pg,
        "put-format-lineage-source",
        "506",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let review = |body: &[u8]| invoke(&pg, "review-pip-tls-workloads", "505", body);
    let current = review(br#"{"schema_version":1}"#);
    assert!(current.status.success(), "{current:?}");
    let current = pip_tls_workloads::Review::decode(&current.stdout).unwrap();
    let report = current.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].section, PipSection::Install);
    assert_eq!(report.files[1].settings[0].role, "cert");
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(current.graph().is_some());
    let early = review(br#"{"schema_version":1,"references_through":1}"#);
    assert!(early.status.success(), "{early:?}");
    let early = pip_tls_workloads::Review::decode(&early.stdout).unwrap();
    assert_eq!(early.report().unwrap().reference_coverage.receipt, None);
    refused(invoke(
        &pg,
        "review-pip-tls-workloads",
        "504",
        br#"{"schema_version":1}"#,
    ));
    refused(invoke(
        &pg,
        "review-maven-workloads",
        "505",
        br#"{"schema_version":1}"#,
    ));
    refused(review(br#"{"schema_version":1,"references_through":3}"#));

    let aws = FormatLineage::from_aws_profiles(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
            vec![
                (
                    Format::AwsSharedProfile,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::Ini, Default::default()),
            ],
            None,
        )
        .unwrap(),
        AwsProfiles {
            sections: vec![
                ProfileSection {
                    file: 0,
                    source: Some(SourceProfile::Selected { profile: 1 }),
                },
                ProfileSection {
                    file: 1,
                    source: None,
                },
            ],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: recorded.capture.clone(),
        ordinals: recorded.ordinals.clone(),
    })
    .unwrap();
    let aws_source = Source::new(71, scan.clone(), aws)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-format-lineage-source", "507", &aws_source)),
        stored
    );
    let review = |id, body: &[u8]| invoke(&pg, "review-aws-profile-workloads", id, body);
    let before = review("507", br#"{"schema_version":1,"references_through":1}"#);
    assert!(before.status.success(), "{before:?}");
    let before = aws_profile_workloads::Review::decode(&before.stdout).unwrap();
    assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
    let current = review("507", br#"{"schema_version":1}"#);
    assert!(current.status.success(), "{current:?}");
    let current = aws_profile_workloads::Review::decode(&current.stdout).unwrap();
    let report = current.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(report.files[1].settings[0].profile, 1);
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(current.graph().is_some());
    refused(review("505", br#"{"schema_version":1}"#));
    refused(review(
        "507",
        br#"{"schema_version":1,"references_through":3}"#,
    ));

    let gradle_source = |scan_run, scan, capture, observed_at| {
        let gradle = FormatLineage::from_gradle_files(
            FormatSnapshot::with_credential_values(
                observed_at,
                vec![
                    (
                        Format::GradleProperties,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::JksKeystore, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GradleFiles {
                system_key_store: Some(FileReference::Selected { occurrence: 1 }),
                jvm_key_store: Some(FileReference::Selected { occurrence: 1 }),
                signing_keyring: Some(FileReference::Deferred {}),
                ..Default::default()
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture,
            ordinals: recorded.ordinals.clone(),
        })
        .unwrap();
        Source::new(scan_run, scan, gradle)
            .unwrap()
            .encode()
            .unwrap()
    };
    let early_source = gradle_source(
        71,
        scan.clone(),
        recorded.capture.clone(),
        "2023-11-14T22:13:23Z",
    );
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "508",
            &early_source
        )),
        stored
    );
    let review = |id, body: &[u8]| invoke(&pg, "review-gradle-workloads", id, body);
    let before = review("508", br#"{"schema_version":1,"references_through":1}"#);
    assert!(before.status.success(), "{before:?}");
    let before = gradle_workloads::Review::decode(&before.stdout).unwrap();
    assert_eq!(before.report().unwrap().reference_coverage.receipt, None);
    let current = review("508", br#"{"schema_version":1,"references_through":2}"#);
    assert!(current.status.success(), "{current:?}");
    let current = gradle_workloads::Review::decode(&current.stdout).unwrap();
    let report = current.report().unwrap();
    assert_eq!(report.reference_coverage.receipt, Some(2));
    assert_eq!(report.files[1].ordinal, 0);
    assert_eq!(
        report.files[1].settings,
        ["system-property-key-store", "jvm-key-store"]
    );
    assert_eq!(report.files[1].declarations.active[0].workload(), 7);
    assert!(current.graph().is_some());
    refused(review("507", br#"{"schema_version":1}"#));
    refused(review(
        "508",
        br#"{"schema_version":1,"references_through":3}"#,
    ));

    use gradle_workloads::comparison::{Alignment, Comparison};
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0045_gradle_workload_comparison.sql"
    )));
    let mut later_scan = json!(scan);
    later_scan["started_ns"] = json!(1_700_000_010_000_000_000_i64);
    later_scan["completed_ns"] = json!(1_700_000_011_000_000_000_i64);
    let later_scan = Snapshot::decode(&serde_json::to_vec(&later_scan).unwrap()).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "74",
            &serde_json::to_vec(&later_scan).unwrap()
        )),
        stored
    );
    let late_source = gradle_source(
        74,
        later_scan.clone(),
        Capture {
            sequence: 18,
            completed_at: "2023-11-14T22:13:31Z".into(),
            ..recorded.capture.clone()
        },
        "2023-11-14T22:13:33Z",
    );
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage-source",
            "509",
            &late_source
        )),
        stored
    );
    let later = review("509", br#"{"schema_version":1,"references_through":2}"#);
    assert!(later.status.success(), "{later:?}");
    let later = gradle_workloads::Review::decode(&later.stdout).unwrap();
    let archive = Comparison::new(current, later, Alignment { workloads: vec![] }).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-gradle-workload-comparison",
            "901",
            &archive.encode().unwrap()
        )),
        stored
    );
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0046_cargo_registry_workload_comparison.sql"
    )));
    let late_cargo = cargo_lineage(
        "2023-11-14T22:13:33Z",
        Capture {
            sequence: 18,
            completed_at: "2023-11-14T22:13:31Z".into(),
            ..recorded.capture.clone()
        },
        binding.ordinals.clone(),
    );
    let late_cargo = Source::new(74, later_scan.clone(), late_cargo)
        .unwrap()
        .encode()
        .unwrap();
    assert_eq!(
        result(invoke(&pg, "put-format-lineage-source", "521", &late_cargo)),
        stored
    );
    let read_late_cargo = |body: &[u8]| {
        let output = invoke(&pg, "review-cargo-registry-workloads", "521", body);
        assert!(output.status.success(), "{output:?}");
        cargo_registry_workloads::Review::decode(&output.stdout).unwrap()
    };
    let cargo_before = read_late_cargo(br#"{"schema_version":1,"references_through":2}"#);
    let cargo_pair = cargo_registry_workloads::comparison::Comparison::new(
        cargo_review,
        cargo_before,
        Alignment { workloads: vec![] },
    )
    .unwrap();
    let cargo_bytes = cargo_pair.encode().unwrap();
    let put_cargo = |run, sources: &[u8], comparison: &[u8]| {
        invoke(
            &pg,
            "put-cargo-registry-workload-comparison",
            run,
            &[sources, comparison].join(&b'\n'),
        )
    };
    let cargo_sources = br#"{"schema_version":1,"earlier":"520","later":"521"}"#;
    assert_eq!(
        result(put_cargo("902", cargo_sources, &cargo_bytes)),
        stored
    );
    refused(put_cargo(
        "903",
        br#"{"schema_version":1,"earlier":"521","later":"520"}"#,
        &cargo_bytes,
    ));
    refused(put_cargo(
        "903",
        br#"{"schema_version":1,"earlier":"0520","later":"521"}"#,
        &cargo_bytes,
    ));
    let declarations = br#"[{"workload":18,"occurrence":0,"observed_ns":1700000013000000000,"valid_from_ns":1700000013000000000}]"#;
    let later_lineage = ScanLineage::from_reference_bytes(later_scan, declarations).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-lineage",
            "74",
            &serde_json::to_vec(&later_lineage).unwrap()
        )),
        stored
    );
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "74", b"")),
        json!({"sequence":3})
    );
    let replay = |sources| invoke(&pg, "replay-gradle-workload-comparison", "901", sources);
    assert_eq!(
        result(replay(
            br#"{"schema_version":1,"earlier":"508","later":"509"}"#
        )),
        json!(archive)
    );
    refused(replay(
        br#"{"schema_version":1,"earlier":"509","later":"508"}"#,
    ));
    refused(replay(
        br#"{"schema_version":1,"earlier":"508","later":"507"}"#,
    ));
    refused(replay(
        br#"{"schema_version":1,"earlier":"508","later":"510"}"#,
    ));
    assert!(
        pg.sql("GRANT UPDATE(scan_run_id) ON ds_private.format_lineage_source_v1 TO ds_coverage")
    );
    refused(replay(
        br#"{"schema_version":1,"earlier":"508","later":"509"}"#,
    ));
    assert_eq!(
        result(invoke(&pg, "get-gradle-workload-comparison", "901", b"")),
        json!(archive)
    );
    assert!(pg
        .sql("REVOKE UPDATE(scan_run_id) ON ds_private.format_lineage_source_v1 FROM ds_coverage"));
    let get_cargo = || invoke(&pg, "get-cargo-registry-workload-comparison", "902", b"");
    assert_eq!(
        result(put_cargo("902", cargo_sources, &cargo_bytes)),
        stored
    );
    assert_eq!(result(get_cargo()), json!(cargo_pair));
    let page = result(invoke(
        &pg,
        "list-cargo-registry-workload-comparisons",
        "",
        b"",
    ));
    assert_eq!(page["runs"][0]["earlier_report"], "520");
    assert_eq!(page["runs"][0]["later_report"], "521");
    assert_eq!(page["runs"][0]["review"]["later"]["references_through"], 2);
    assert_eq!(
        page["runs"][0]["review"]["later"]["reference_receipt"],
        Value::Null
    );
    assert_eq!(
        read_late_cargo(br#"{"schema_version":1}"#)
            .report()
            .unwrap()
            .reference_coverage
            .receipt,
        Some(3)
    );
    assert!(pg.sql(
        "GRANT UPDATE(snapshot) ON ds_private.cargo_registry_workload_comparison_v1 TO ds_coverage"
    ));
    refused(get_cargo());
    assert!(pg.sql("REVOKE UPDATE(snapshot) ON ds_private.cargo_registry_workload_comparison_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.cargo_registry_workload_comparison_v1 SET earlier_report_id=508 WHERE run_id=902"));
    refused(get_cargo());
}
