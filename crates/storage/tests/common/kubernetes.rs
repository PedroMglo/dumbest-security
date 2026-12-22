use ds_domain::{
    file_objects::history::Capture,
    formats::{lineage::RecordedFormatSources, CredentialValueKind, CredentialValueKinds},
    kubernetes::{
        comparison, Id, ImagePullAssignment, Location, ObjectSources, RegistryCredential,
        RegistryEvidence, RegistrySecretKind, ServiceAccountPull, ServiceAccountPulls,
        ServiceAccountSelection, Snapshot, Store, TlsCertificates, TlsEvidence, PAGE_SIZE,
    },
    x509::CertificateValidity,
    RunId,
};

pub const FIXTURE: &[u8] = include_bytes!("../../../../fixtures/kubernetes-snapshot-v1.json");
const INGRESS_FIXTURE: &[u8] =
    include_bytes!("../../../../fixtures/kubernetes-ingress-tls-v2.json");
pub const COMPARISON_FIXTURE: &[u8] =
    include_bytes!("../../../../fixtures/kubernetes-comparison-v1.json");

pub fn records() -> [Snapshot; 2] {
    [
        Snapshot::decode(FIXTURE).unwrap(),
        Snapshot::decode(INGRESS_FIXTURE).unwrap(),
    ]
}

pub fn exercise<S: Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [first, second] = records();
    let a = RunId::parse("60").unwrap();
    let b = RunId::parse("61").unwrap();
    assert!(store.list_kubernetes(None).unwrap().runs.is_empty());
    for (run, snapshot, conflict) in [(&a, &first, &second), (&b, &second, &first)] {
        assert_eq!(store.read_kubernetes(run).unwrap(), None);
        store.put_kubernetes(run, snapshot).unwrap();
        store.put_kubernetes(run, snapshot).unwrap();
        assert!(store.put_kubernetes(run, conflict).is_err());
        assert_eq!(store.read_kubernetes(run).unwrap().as_ref(), Some(snapshot));
    }
    let page = store.list_kubernetes(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.next_after, None);
    assert_eq!(page.runs.len(), 2);
    for (row, run, snapshot) in [(&page.runs[0], &a, &first), (&page.runs[1], &b, &second)] {
        let expected = Snapshot::stored_summary(run, &snapshot.encode().unwrap()).unwrap();
        assert_eq!(row, &expected);
    }
    assert_eq!(
        store.list_kubernetes(Some(&a)).unwrap().runs,
        page.runs[1..]
    );
    assert!(store.list_kubernetes(Some(&b)).unwrap().runs.is_empty());

    let recorded_run = RunId::parse("64").unwrap();
    let recorded = Snapshot::decode(INGRESS_FIXTURE)
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: Capture {
                sequence: 12,
                completed_at: "2026-03-01T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 7,
            },
            ordinals: vec![1, 4],
        })
        .unwrap();
    store.put_kubernetes(&recorded_run, &recorded).unwrap();
    assert_eq!(
        store.read_kubernetes(&recorded_run).unwrap().as_ref(),
        Some(&recorded)
    );
    let attributed_run = RunId::parse("65").unwrap();
    let attributed = recorded
        .with_object_sources(ObjectSources {
            secrets: vec![0, 0],
            workloads: vec![1, 1, 1],
        })
        .unwrap();
    store.put_kubernetes(&attributed_run, &attributed).unwrap();
    let reopened = store.read_kubernetes(&attributed_run).unwrap().unwrap();
    assert_eq!(reopened, attributed);
    assert_eq!(reopened.secret_occurrence(0), Some(1));
    assert_eq!(reopened.workload_occurrence(0), Some(4));

    let certificates_run = RunId::parse("66").unwrap();
    let certificates = attributed
        .with_tls_certificates(vec![TlsCertificates {
            certificate_key: None,
            secret: Id::new(1).unwrap(),
            evidence: TlsEvidence::Observed {
                certificates: vec![CertificateValidity {
                    not_before: 1_767_225_600,
                    not_after: 1_769_904_000,
                }],
            },
        }])
        .unwrap();
    store
        .put_kubernetes(&certificates_run, &certificates)
        .unwrap();
    assert_eq!(
        store.read_kubernetes(&certificates_run).unwrap().as_ref(),
        Some(&certificates)
    );

    let registry_run = RunId::parse("67").unwrap();
    let registry = certificates
        .with_registry_credentials(vec![RegistryCredential {
            secret: Id::new(2).unwrap(),
            kind: RegistrySecretKind::DockerConfigJson,
            evidence: RegistryEvidence::Observed {
                entries: 1,
                credential_value_kinds: CredentialValueKind::Literal.into(),
            },
        }])
        .unwrap();
    store.put_kubernetes(&registry_run, &registry).unwrap();
    let reopened = store.read_kubernetes(&registry_run).unwrap().unwrap();
    assert_eq!(reopened, registry);
    assert_eq!(reopened.tls_certificates().len(), 1);
    assert_eq!(reopened.secret_occurrence(1), Some(1));

    let account_run = RunId::parse("68").unwrap();
    let one = Id::new(1).unwrap();
    let recorded_pulls = registry
        .with_service_account_pulls(ServiceAccountPulls {
            accounts: vec![ServiceAccountPull {
                scope: one,
                file: 1,
                secrets: vec![one],
            }],
            assignments: vec![ImagePullAssignment {
                workload: Id::new(3).unwrap(),
                account: one,
                selection: ServiceAccountSelection::Defaulted,
            }],
        })
        .unwrap();
    store.put_kubernetes(&account_run, &recorded_pulls).unwrap();
    let reopened = store.read_kubernetes(&account_run).unwrap().unwrap();
    assert_eq!(reopened, recorded_pulls);
    assert_eq!(reopened.service_account_origin(2).unwrap().occurrence, 4);
    assert_eq!(
        reopened.selectors(2).next().unwrap().location,
        Location::ServiceAccountImagePull
    );

    for number in 8001..=8103 {
        let run = RunId::parse(&number.to_string()).unwrap();
        store.put_kubernetes(&run, &first).unwrap();
    }
    let cutoff = RunId::parse("8000").unwrap();
    let page = store.list_kubernetes(Some(&cutoff)).unwrap();
    assert_eq!(page.next_after.as_deref(), Some("8100"));
    assert_eq!(page.runs.len(), PAGE_SIZE);
    for (number, summary) in (8001..=8100).zip(&page.runs) {
        assert_eq!(summary.run, number.to_string());
        assert_eq!(summary.requests, 7);
    }
    let boundary = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    store.put_kubernetes(&cutoff, &second).unwrap();
    let tail = store.list_kubernetes(Some(&boundary)).unwrap();
    assert_eq!(tail.next_after, None);
    assert_eq!(
        tail.runs
            .iter()
            .map(|row| row.run.as_str())
            .collect::<Vec<_>>(),
        ["8101", "8102", "8103"]
    );
}

pub fn exercise_concurrent(
    mut roundtrip: impl FnMut(&RunId, [&Snapshot; 2]) -> ([bool; 2], Snapshot),
) {
    let [first, second] = records();
    let identical = RunId::parse("62").unwrap();
    let (accepted, reopened) = roundtrip(&identical, [&first, &first]);
    assert_eq!(accepted, [true, true]);
    assert_eq!(reopened, first);
    let conflict = RunId::parse("63").unwrap();
    let (accepted, reopened) = roundtrip(&conflict, [&first, &second]);
    match accepted {
        [true, false] => assert_eq!(reopened, first),
        [false, true] => assert_eq!(reopened, second),
        other => panic!("expected exactly one winning write, got {other:?}"),
    }
}

fn comparisons() -> [comparison::Comparison; 2] {
    let first = comparison::Comparison::decode(COMPARISON_FIXTURE).unwrap();
    let mut second: serde_json::Value = serde_json::from_slice(COMPARISON_FIXTURE).unwrap();
    second["compared_at"] = serde_json::json!("2026-03-04T00:00:00Z");
    [
        first,
        comparison::Comparison::decode(&serde_json::to_vec(&second).unwrap()).unwrap(),
    ]
}

pub fn exercise_comparisons<S: comparison::Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [first, second] = comparisons();
    let existing = RunId::parse("60").unwrap();
    assert!(store
        .list_kubernetes_comparisons(None)
        .unwrap()
        .runs
        .is_empty());
    assert_eq!(store.read_kubernetes_comparison(&existing).unwrap(), None);
    for _ in 0..2 {
        store.put_kubernetes_comparison(&existing, &first).unwrap();
    }
    assert!(store.put_kubernetes_comparison(&existing, &second).is_err());
    assert_eq!(
        store
            .read_kubernetes_comparison(&existing)
            .unwrap()
            .as_ref(),
        Some(&first)
    );

    let ingress = RunId::parse("61").unwrap();
    let mut later: serde_json::Value = serde_json::from_slice(INGRESS_FIXTURE).unwrap();
    later["observed_at"] = serde_json::json!("2026-03-02T00:00:00Z");
    let mixed = comparison::Comparison::new(
        "2026-03-03T00:00:00Z",
        Snapshot::decode(FIXTURE).unwrap(),
        Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap(),
        Vec::new(),
        Vec::new(),
    )
    .unwrap();
    store.put_kubernetes_comparison(&ingress, &mixed).unwrap();
    assert_eq!(
        store.read_kubernetes_comparison(&ingress).unwrap().as_ref(),
        Some(&mixed)
    );

    let attributed_run = RunId::parse("64").unwrap();
    let mut attributed: serde_json::Value = serde_json::from_slice(COMPARISON_FIXTURE).unwrap();
    for (side, date, sequence, ordinals) in [
        ("earlier", "2026-03-01T00:00:00Z", 11, [2, 4]),
        ("later", "2026-03-02T00:00:00Z", 19, [7, 9]),
    ] {
        attributed[side]["schema_version"] = serde_json::json!(4);
        attributed[side]["recorded_sources"] = serde_json::json!({
            "capture":{"sequence":sequence,"completed_at":date,"complete":true,
                "profile_registry_version":5,"candidates":10},
            "ordinals":ordinals
        });
        attributed[side]["object_sources"] =
            serde_json::json!({"secrets":[0,0,0],"workloads":[1,1]});
    }
    attributed["schema_version"] = serde_json::json!(5);
    attributed["later"]["schema_version"] = serde_json::json!(5);
    attributed["later"]["tls_certificates"] = serde_json::json!([
        {"secret":1,"evidence":{"status":"unavailable"}}
    ]);
    let mut exact = attributed.clone();
    exact["schema_version"] = serde_json::json!(6);
    exact["earlier"]["schema_version"] = serde_json::json!(5);
    for (side, secret) in [("earlier", 2), ("later", 1)] {
        exact[side]["tls_certificates"] = serde_json::json!([
            {"secret":secret,"evidence":{"status":"observed","certificates":[
                {"not_before":1767225600,"not_after":1769904000}
            ]}}
        ]);
    }
    exact["tls_certificate_matches"] = serde_json::json!([
        {"secret":{"earlier":2,"later":1},"identical":[{"earlier":1,"later":1}]}
    ]);
    let mut registry = exact.clone();
    registry["schema_version"] = serde_json::json!(7);
    let literal: CredentialValueKinds = CredentialValueKind::Literal.into();
    for (side, secret, entries) in [("earlier", 1, 1), ("later", 3, 2)] {
        registry[side]["schema_version"] = serde_json::json!(6);
        registry[side]["registry_credentials"] = serde_json::json!([
            {"secret":secret,"kind":"docker_config_json",
                "evidence":{"status":"observed","entries":entries,"credential_value_kinds":literal}}
        ]);
    }
    let registry = comparison::Comparison::decode(&serde_json::to_vec(&registry).unwrap()).unwrap();
    let registry_run = RunId::parse("66").unwrap();
    store
        .put_kubernetes_comparison(&registry_run, &registry)
        .unwrap();
    let restored = store
        .read_kubernetes_comparison(&registry_run)
        .unwrap()
        .unwrap();
    assert_eq!(restored, registry);
    assert_eq!(restored.tls_certificate_matches().len(), 1);
    assert_eq!(
        restored.endpoints()[1].registry_credentials()[0]
            .secret
            .get(),
        3
    );

    let exact = comparison::Comparison::decode(&serde_json::to_vec(&exact).unwrap()).unwrap();
    let exact_run = RunId::parse("65").unwrap();
    store.put_kubernetes_comparison(&exact_run, &exact).unwrap();
    assert_eq!(
        store
            .read_kubernetes_comparison(&exact_run)
            .unwrap()
            .as_ref(),
        Some(&exact)
    );

    let attributed =
        comparison::Comparison::decode(&serde_json::to_vec(&attributed).unwrap()).unwrap();
    store
        .put_kubernetes_comparison(&attributed_run, &attributed)
        .unwrap();
    let reopened = store
        .read_kubernetes_comparison(&attributed_run)
        .unwrap()
        .unwrap();
    assert_eq!(reopened, attributed);
    let [earlier, later] = reopened.endpoints();
    assert_eq!(earlier.workload_occurrence(0), Some(4));
    assert_eq!(later.secret_occurrence(0), Some(7));
    assert!(earlier.tls_certificates().is_empty());
    assert_eq!(
        later.tls_certificates()[0].evidence,
        TlsEvidence::Unavailable {}
    );

    for number in 8001..=8101 {
        let run = RunId::parse(&number.to_string()).unwrap();
        store.put_kubernetes_comparison(&run, &first).unwrap();
    }
    let cutoff = RunId::parse("8000").unwrap();
    let page = store.list_kubernetes_comparisons(Some(&cutoff)).unwrap();
    assert_eq!(page.next_after.as_deref(), Some("8100"));
    assert_eq!(page.runs.len(), PAGE_SIZE);
    for (number, row) in (8001..=8100).zip(page.runs) {
        assert_eq!(row.run, number.to_string());
        assert_eq!(row.matched_workloads, 1);
        assert_eq!(row.earlier_workloads, 2);
        assert_eq!(row.later_workloads, 2);
    }
    let boundary = RunId::parse("8100").unwrap();
    let page = store.list_kubernetes_comparisons(Some(&boundary)).unwrap();
    assert_eq!(page.next_after, None);
    assert_eq!(page.runs.len(), 1);
    assert_eq!(page.runs[0].run, "8101");
}

pub fn exercise_concurrent_comparisons(
    mut roundtrip: impl FnMut(
        &RunId,
        [&comparison::Comparison; 2],
    ) -> ([bool; 2], comparison::Comparison),
) {
    let [first, second] = comparisons();
    let identical = RunId::parse("62").unwrap();
    let (accepted, reopened) = roundtrip(&identical, [&first, &first]);
    assert_eq!(accepted, [true, true]);
    assert_eq!(reopened, first);
    let conflict = RunId::parse("63").unwrap();
    let (accepted, reopened) = roundtrip(&conflict, [&first, &second]);
    match accepted {
        [true, false] => assert_eq!(reopened, first),
        [false, true] => assert_eq!(reopened, second),
        other => panic!("expected exactly one winning comparison, got {other:?}"),
    }
}
