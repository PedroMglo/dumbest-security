use ds_domain::{
    ssh::{Algorithm, InputKind, KeyObservation, SshSnapshot, SshStore, SSH_PAGE_SIZE},
    RunId,
};

pub const CAPTURE: &[u8] = include_bytes!("../../../../fixtures/ssh-snapshot-v1.json");

pub fn records() -> [SshSnapshot; 2] {
    let authorized = SshSnapshot::decode(CAPTURE).unwrap();
    let public = SshSnapshot::new(
        "2026-03-01T00:00:00Z",
        InputKind::Public,
        vec![KeyObservation {
            key: 0,
            algorithm: Algorithm::Rsa,
            options_present: false,
        }],
    )
    .unwrap();
    [authorized, public]
}

pub fn exercise<S: SshStore>(store: &mut S)
where
    S::Error: std::fmt::Debug,
{
    let [authorized, public] = records();
    let first = RunId::parse("60").unwrap();
    let second = RunId::parse("61").unwrap();
    let third = RunId::parse("65").unwrap();
    let paired = SshSnapshot::decode(include_bytes!(
        "../../../../fixtures/ssh-paired-snapshot-v2.json"
    ))
    .unwrap();
    let hosts = SshSnapshot::decode(include_bytes!(
        "../../../../fixtures/ssh-known-hosts-paired-v4.json"
    ))
    .unwrap();
    let fourth = RunId::parse("66").unwrap();
    let fifth = RunId::parse("67").unwrap();
    let sixth = RunId::parse("68").unwrap();
    let recorded = SshSnapshot::decode(include_bytes!(
        "../../../../fixtures/ssh-recorded-snapshot-v5.json"
    ))
    .unwrap();
    let recorded_pair = SshSnapshot::decode(include_bytes!(
        "../../../../fixtures/ssh-recorded-pair-v6.json"
    ))
    .unwrap();
    assert!(store.read_ssh(&first).unwrap().is_none());
    store.put_ssh(&first, &authorized).unwrap();
    store.put_ssh(&first, &authorized).unwrap();
    store.put_ssh(&second, &public).unwrap();
    assert!(store.put_ssh(&first, &public).is_err());
    store.put_ssh(&third, &paired).unwrap();
    store.put_ssh(&third, &paired).unwrap();
    assert!(store.put_ssh(&third, &authorized).is_err());
    let saved = store.read_ssh(&first).unwrap().unwrap();
    assert_eq!(saved, authorized);
    assert_eq!(
        saved.graph().unwrap().graph(),
        authorized.graph().unwrap().graph()
    );
    assert_eq!(store.read_ssh(&second).unwrap(), Some(public));
    let saved_pair = store.read_ssh(&third).unwrap().unwrap();
    assert_eq!(saved_pair, paired);
    assert_eq!(saved_pair.comparison().unwrap().both, ["key.01"]);
    assert_eq!(saved_pair.graph().unwrap().graph().scan_runs.len(), 2);
    store.put_ssh(&fourth, &hosts).unwrap();
    store.put_ssh(&fourth, &hosts).unwrap();
    assert!(store.put_ssh(&fourth, &paired).is_err());
    assert_eq!(store.read_ssh(&fourth).unwrap(), Some(hosts));
    store.put_ssh(&fifth, &recorded).unwrap();
    store.put_ssh(&fifth, &recorded).unwrap();
    assert!(store.put_ssh(&fifth, &authorized).is_err());
    assert_eq!(store.read_ssh(&fifth).unwrap().as_ref(), Some(&recorded));
    store.put_ssh(&sixth, &recorded_pair).unwrap();
    store.put_ssh(&sixth, &recorded_pair).unwrap();
    assert!(store.put_ssh(&sixth, &recorded).is_err());
    assert_eq!(
        store.read_ssh(&sixth).unwrap().as_ref(),
        Some(&recorded_pair)
    );
    let summary = store.list_ssh(None).unwrap();
    assert_eq!(summary.schema_version, 1);
    assert_eq!(summary.runs.len(), 6);
    assert_eq!(summary.runs[0].run, "60");
    assert_eq!(summary.runs[0].observed_at, "2026-03-01T00:00:00Z");
    assert_eq!(summary.runs[0].snapshot_version, 1);
    assert_eq!(summary.runs[0].input_kind, InputKind::AuthorizedKeys);
    assert_eq!(summary.runs[0].entries, 3);
    assert_eq!(summary.runs[0].distinct_public_keys, 2);
    assert_eq!(summary.runs[2].snapshot_version, 2);
    assert_eq!(summary.runs[2].entries, 5);
    assert_eq!(summary.runs[2].distinct_public_keys, 3);
    assert_eq!(summary.runs[3].input_kind, InputKind::KnownHosts);
    assert_eq!(summary.runs[3].snapshot_version, 4);
    assert_eq!(summary.runs[3].entries, 4);
    assert_eq!(summary.runs[4].snapshot_version, 5);
    assert_eq!(summary.runs[4].entries, 3);
    assert_eq!(summary.runs[5].snapshot_version, 6);
    assert_eq!(summary.runs[5].entries, 5);
    assert!(summary.next_after.is_none());
    assert_eq!(
        store.list_ssh(Some(&first)).unwrap().runs,
        summary.runs[1..]
    );

    use ds_domain::ssh::certificate::{CertificateGroup, CertificateKind};
    let certificate_run = RunId::parse("69").unwrap();
    let mut sources = recorded.recorded_sources().unwrap().clone();
    sources.files.truncate(1);
    sources.files[0].lines = vec![2, 4];
    let certificate = SshSnapshot::certificates(
        "2026-03-01T00:00:00Z",
        vec![CertificateGroup {
            algorithm: Algorithm::Ed25519,
            kind: CertificateKind::Host,
            valid_after: 1_700_000_000,
            valid_before: u64::MAX,
        }],
        vec![0, 0],
    )
    .unwrap()
    .with_recorded_sources(sources)
    .unwrap();
    store.put_ssh(&certificate_run, &certificate).unwrap();
    store.put_ssh(&certificate_run, &certificate).unwrap();
    assert!(store.put_ssh(&certificate_run, &authorized).is_err());
    assert_eq!(
        store.read_ssh(&certificate_run).unwrap().as_ref(),
        Some(&certificate)
    );
    let listed = store.list_ssh(Some(&sixth)).unwrap();
    assert_eq!(listed.runs.len(), 1);
    assert_eq!(listed.runs[0].input_kind, InputKind::Certificates);
    assert_eq!(listed.runs[0].distinct_certificates, Some(1));

    for number in 8001..=8102 {
        store
            .put_ssh(&RunId::parse(&number.to_string()).unwrap(), &authorized)
            .unwrap();
    }
    let page = store
        .list_ssh(Some(&RunId::parse("8000").unwrap()))
        .unwrap();
    assert_eq!(page.runs.len(), SSH_PAGE_SIZE);
    assert_eq!(page.next_after.as_deref(), Some("8100"));
    let next = store
        .list_ssh(RunId::parse(page.next_after.as_deref().unwrap()).as_ref())
        .unwrap();
    assert_eq!(
        next.runs.iter().map(|r| r.run.as_str()).collect::<Vec<_>>(),
        ["8101", "8102"]
    );
    assert!(next.next_after.is_none());
}
