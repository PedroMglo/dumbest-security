use ds_domain::{
    file_objects::history::Capture,
    x509::{CertificateFile, Pkcs12Coverage, Pkcs12FileCoverage, RecordedCertificateSources},
    x509::{CrlCheck, RevocationEvidence, VerifiedUsage, X509Snapshot, X509Store, X509_PAGE_SIZE},
    RunId,
};

pub const BUNDLE: &[u8] = include_bytes!("../../../../fixtures/x509-snapshot-v1.json");

pub fn records() -> [X509Snapshot; 2] {
    let report = || X509Snapshot::decode(BUNDLE).unwrap();
    [
        report()
            .with_references(vec![(7, 1)], vec![(3, 0)])
            .unwrap(),
        report().with_verified_path(vec![0, 1], true).unwrap(),
    ]
}

pub fn exercise<S: X509Store>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [context, verified] = records();
    let first = RunId::parse("70").unwrap();
    let second = RunId::parse("71").unwrap();
    let third = RunId::parse("74").unwrap();
    let fourth = RunId::parse("75").unwrap();
    let fifth = RunId::parse("76").unwrap();
    let sixth = RunId::parse("77").unwrap();
    let seventh = RunId::parse("78").unwrap();
    let eighth = RunId::parse("79").unwrap();
    let ninth = RunId::parse("80").unwrap();
    let client = X509Snapshot::decode(include_bytes!(
        "../../../../fixtures/x509-client-uri-snapshot-v2.json"
    ))
    .unwrap();
    let combined = X509Snapshot::decode(include_bytes!(
        "../../../../fixtures/x509-verified-references-v3.json"
    ))
    .unwrap();
    let at = ds_domain::graph::timestamp("2026-03-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let revoked = X509Snapshot::decode(BUNDLE)
        .unwrap()
        .with_references(vec![(7, 1)], vec![(3, 0)])
        .unwrap()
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
    let recorded = X509Snapshot::decode(BUNDLE)
        .unwrap()
        .with_recorded_sources(RecordedCertificateSources {
            bundle_page: None,
            capture: Capture {
                sequence: 17,
                completed_at: "2026-02-28T23:59:59Z".into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 3,
            },
            files: vec![
                CertificateFile {
                    ordinal: 1,
                    certificates: vec![0, 1],
                },
                CertificateFile {
                    ordinal: 2,
                    certificates: vec![0],
                },
            ],
        })
        .unwrap();
    let attach = |report: &X509Snapshot| {
        X509Snapshot::decode(&report.encode().unwrap())
            .unwrap()
            .with_recorded_sources(recorded.recorded_sources().unwrap().clone())
            .unwrap()
    };
    let recorded_verified = attach(&verified);
    let recorded_revoked = attach(&revoked);
    let partial = X509Snapshot::new_partial_pkcs12_inventory(
        at,
        vec![],
        Pkcs12Coverage::Recorded {
            files: vec![Pkcs12FileCoverage {
                ordinal: 1,
                unread_encrypted_safes: 1.try_into().unwrap(),
            }],
        },
        Some(RecordedCertificateSources {
            bundle_page: None,
            capture: recorded.recorded_sources().unwrap().capture.clone(),
            files: vec![CertificateFile {
                ordinal: 1,
                certificates: vec![],
            }],
        }),
    )
    .unwrap();
    assert!(store.read_x509(&first).unwrap().is_none());
    for (run, report) in [
        (&first, &context),
        (&second, &verified),
        (&third, &client),
        (&fourth, &combined),
        (&fifth, &revoked),
        (&sixth, &recorded),
        (&seventh, &recorded_verified),
        (&eighth, &recorded_revoked),
        (&ninth, &partial),
    ] {
        store.put_x509(run, report).unwrap();
        store.put_x509(run, report).unwrap();
        let saved = store.read_x509(run).unwrap().unwrap();
        assert_eq!(&saved, report);
        assert_eq!(
            saved.graph().unwrap().graph(),
            report.graph().unwrap().graph()
        );
    }
    let reopened = store.read_x509(&fifth).unwrap().unwrap();
    assert_eq!(
        reopened.revocation_report().unwrap().revoked[0].deployments,
        [(3, 0)]
    );
    assert!(store.put_x509(&first, &verified).is_err());
    let page = store.list_x509(None).unwrap();
    assert_eq!(page.schema_version, 1);
    assert_eq!(page.runs.len(), 9);
    assert!(page.next_after.is_none());
    assert_eq!(page.runs[0].observed_at, "2026-03-01T00:00:00Z");
    assert_eq!(page.runs[0].certificates, 2);
    assert_eq!(page.runs[0].unread_encrypted_safes, None);
    assert_eq!(page.runs[0].declared_references, 2);
    assert_eq!(page.runs[0].verified_path_length, None);
    assert_eq!(page.runs[1].verified_path_length, Some(2));
    assert!(page.runs[1].revocation_checked);
    assert_eq!(page.runs[2].snapshot_version, 2);
    assert_eq!(
        page.runs[2].verified_usage,
        Some(VerifiedUsage::TlsClientUri)
    );
    assert_eq!(page.runs[3].snapshot_version, 3);
    assert_eq!(page.runs[3].declared_references, 3);
    assert_eq!(page.runs[3].verified_path_length, Some(2));
    assert_eq!(page.runs[4].snapshot_version, 4);
    assert_eq!(page.runs[4].revoked_certificates, Some(1));
    assert_eq!(page.runs[4].verified_path_length, None);
    assert!(page.runs[4].revocation_checked);
    assert_eq!(page.runs[5].snapshot_version, 5);
    assert_eq!(page.runs[5].certificates, 2);
    assert_eq!(page.runs[5].verified_path_length, None);
    assert_eq!(page.runs[6].snapshot_version, 6);
    assert_eq!(page.runs[6].verified_path_length, Some(2));
    assert_eq!(page.runs[7].snapshot_version, 6);
    assert_eq!(page.runs[7].verified_path_length, None);
    assert_eq!(page.runs[7].revoked_certificates, Some(1));
    assert_eq!(page.runs[8].snapshot_version, 9);
    assert_eq!(page.runs[8].certificates, 0);
    assert_eq!(page.runs[8].unread_encrypted_safes, Some(1));

    for number in 8001..=8101 {
        store
            .put_x509(&RunId::parse(&number.to_string()).unwrap(), &verified)
            .unwrap();
    }
    let page = store
        .list_x509(Some(&RunId::parse("8000").unwrap()))
        .unwrap();
    assert_eq!(page.runs.len(), X509_PAGE_SIZE);
    let cursor = RunId::parse(page.next_after.as_deref().unwrap()).unwrap();
    assert_eq!(cursor.as_str(), "8100");
    let next = store.list_x509(Some(&cursor)).unwrap();
    assert_eq!(next.runs.len(), 1);
    assert_eq!(next.runs[0].run, "8101");
    assert!(next.next_after.is_none());
}
