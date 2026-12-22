use ds_isolation::MemoryGuard;
use ds_pki::{inspect_synthetic_server, Refusal, ServerInspection, ServerValidation};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType,
    IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose, RevocationReason, RevokedCertParams,
};
use serde_json::json;

const NAME: &str = "crl-leaf-canary.synthetic.invalid";

pub(super) struct Fixtures {
    certificates: Vec<u8>,
    restricted_issuer: Vec<u8>,
    root_clear: Vec<u8>,
    root_revoked: Vec<u8>,
    root_expired: Vec<u8>,
    issuer_clear: Vec<u8>,
    issuer_revoked: Vec<u8>,
    issuer_future: Vec<u8>,
    future_entry: Vec<u8>,
    duplicate_entry: Vec<u8>,
    wrong_signature: Vec<u8>,
    observed: i64,
}

pub(super) fn fixtures() -> Fixtures {
    let ca = |name| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
    };
    let params = ca("crl-root-canary");
    let root_key = KeyPair::generate().unwrap();
    let root_cert = params.self_signed(&root_key).unwrap();
    let mut restricted = params.clone();
    restricted.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let restricted_root = restricted.self_signed(&root_key).unwrap();
    let root = Issuer::new(params, root_key);
    let mut params = ca("crl-intermediate-canary");
    params.serial_number = Some(17u64.into());
    let issuer_key = KeyPair::generate().unwrap();
    let issuer_cert = params.signed_by(&issuer_key, &root).unwrap();
    let mut restricted = params.clone();
    restricted.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let restricted_issuer = restricted.signed_by(&issuer_key, &root).unwrap();
    let unrelated = Issuer::new(params.clone(), KeyPair::generate().unwrap());
    let issuer = Issuer::new(params, issuer_key);
    let mut leaf = CertificateParams::new(vec![NAME.into()]).unwrap();
    leaf.serial_number = Some(29u64.into());
    let leaf = leaf
        .signed_by(&KeyPair::generate().unwrap(), &issuer)
        .unwrap();
    let day = |day| date_time_ymd(2026, 4, day);
    let revoked = |serial: u64, date| RevokedCertParams {
        serial_number: serial.into(),
        revocation_time: day(date),
        reason_code: Some(RevocationReason::KeyCompromise),
        invalidity_date: None,
    };
    let list = |signer: &Issuer<'_, KeyPair>, number: u64, start, end, revoked_certs| {
        CertificateRevocationListParams {
            this_update: day(start),
            next_update: day(end),
            crl_number: number.into(),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(signer)
        .unwrap()
        .der()
        .to_vec()
    };
    Fixtures {
        certificates: super::pem_bundle(&[&leaf, &issuer_cert, &root_cert, &restricted_root]),
        restricted_issuer: super::pem_bundle(&[&leaf, &restricted_issuer, &root_cert]),
        root_clear: list(&root, 1, 4, 10, vec![]),
        root_revoked: list(&root, 2, 4, 10, vec![revoked(17, 3)]),
        root_expired: list(&root, 3, 4, 6, vec![]),
        issuer_clear: list(&issuer, 1, 6, 10, vec![]),
        issuer_revoked: list(&issuer, 2, 4, 10, vec![revoked(29, 3)]),
        issuer_future: list(&issuer, 3, 7, 10, vec![]),
        future_entry: list(&issuer, 4, 4, 10, vec![revoked(29, 7)]),
        duplicate_entry: list(&issuer, 5, 4, 10, vec![revoked(29, 3), revoked(29, 3)]),
        wrong_signature: list(&unrelated, 1, 4, 10, vec![]),
        observed: day(6).unix_timestamp(),
    }
}

impl Fixtures {
    fn inspect(
        &self,
        guard: &MemoryGuard,
        root: usize,
        crls: &[&[u8]],
    ) -> Result<ServerInspection, Refusal> {
        self.inspect_bundle(guard, &self.certificates, root, crls)
    }

    fn inspect_bundle(
        &self,
        guard: &MemoryGuard,
        certificates: &[u8],
        root: usize,
        crls: &[&[u8]],
    ) -> Result<ServerInspection, Refusal> {
        let sizes: Vec<_> = crls.iter().map(|crl| crl.len()).collect();
        let header = json!({"schema_version":2,"leaf":0,"anchors":[root],"server_name":NAME,"crl_sizes":sizes});
        self.inspect_request(guard, certificates, &header, crls)
    }

    fn inspect_request(
        &self,
        guard: &MemoryGuard,
        certificates: &[u8],
        header: &serde_json::Value,
        crls: &[&[u8]],
    ) -> Result<ServerInspection, Refusal> {
        let mut payload = certificates.to_vec();
        for crl in crls {
            payload.extend_from_slice(crl);
        }
        inspect_synthetic_server(
            guard,
            &serde_json::to_vec(header).unwrap(),
            &payload,
            self.observed,
        )
    }
}

pub(super) fn exercise(guard: &MemoryGuard, f: &Fixtures) {
    exercise_attribution(guard, f);
    let checked = f
        .inspect(guard, 2, &[&f.root_clear, &f.issuer_clear])
        .unwrap();
    assert_eq!(
        checked.report.validation,
        ServerValidation::Verified {
            path: vec![0, 1, 2]
        }
    );
    assert!(checked.report.revocation_checked);
    let graph = checked.graph.unwrap();
    assert_eq!(graph.graph().relationships.len(), 2);
    assert_eq!(
        graph
            .graph()
            .observations
            .iter()
            .filter(|o| o.rule_id == "x509.server-path.crl.v1")
            .count(),
        2
    );
    assert!(!serde_json::to_string(graph.graph())
        .unwrap()
        .contains("canary"));

    for pair in [
        [f.root_clear.as_slice(), f.issuer_revoked.as_slice()],
        [&f.root_revoked, &f.issuer_clear],
    ] {
        let result = f.inspect(guard, 2, &pair).unwrap();
        assert_eq!(result.report.validation, ServerValidation::Revoked);
        assert!(result.report.revocation_checked);
        assert!(result.graph.is_none());
        assert!(!serde_json::to_string(&result.report)
            .unwrap()
            .contains("canary"));
    }
    for lists in [
        &[f.root_clear.as_slice()][..],
        &[f.issuer_clear.as_slice()][..],
        &[f.root_expired.as_slice(), f.issuer_clear.as_slice()][..],
        &[f.root_clear.as_slice(), f.issuer_future.as_slice()][..],
        &[f.root_clear.as_slice(), f.wrong_signature.as_slice()][..],
    ] {
        let result = f.inspect(guard, 2, lists).unwrap();
        assert_eq!(
            result.report.validation,
            ServerValidation::RevocationUnavailable
        );
        assert!(!result.report.revocation_checked);
        assert!(result.graph.is_none());
    }
    let no_usage = f
        .inspect(guard, 3, &[&f.root_clear, &f.issuer_clear])
        .unwrap();
    assert_eq!(no_usage.report.validation, ServerValidation::AnchorRejected);
    assert!(no_usage.graph.is_none());
    let no_usage = f
        .inspect_bundle(
            guard,
            &f.restricted_issuer,
            2,
            &[&f.root_clear, &f.issuer_clear],
        )
        .unwrap();
    assert_eq!(
        no_usage.report.validation,
        ServerValidation::RevocationUnavailable
    );
    assert!(no_usage.graph.is_none());

    for lists in [
        [f.issuer_clear.as_slice(), f.issuer_revoked.as_slice()],
        [&f.issuer_revoked, &f.issuer_clear],
    ] {
        assert_eq!(f.inspect(guard, 2, &lists).err(), Some(Refusal::Duplicate));
    }
    assert_eq!(
        f.inspect(guard, 2, &[&f.future_entry]).err(),
        Some(Refusal::Malformed)
    );
    assert_eq!(
        f.inspect(guard, 2, &[&f.duplicate_entry]).err(),
        Some(Refusal::Duplicate)
    );
    assert_eq!(
        f.inspect(guard, 2, &[&f.root_clear[..f.root_clear.len() - 1]])
            .err(),
        Some(Refusal::Malformed)
    );
    assert_eq!(f.inspect(guard, 2, &[]).err(), Some(Refusal::Size));

    for invalid in [
        r#"{"schema_version":2,"leaf":0,"anchors":[2],"server_name":"crl-leaf-canary.synthetic.invalid"}"#,
        r#"{"schema_version":2,"leaf":0,"anchors":[2],"server_name":"crl-leaf-canary.synthetic.invalid","crl_sizes":null}"#,
        r#"{"schema_version":2,"leaf":0,"anchors":[2],"server_name":"crl-leaf-canary.synthetic.invalid","crl_sizes":[16384,16384,16384,16384,16384]}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[2],"server_name":"crl-leaf-canary.synthetic.invalid","crl_sizes":[]}"#,
    ] {
        assert!(
            inspect_synthetic_server(guard, invalid.as_bytes(), &f.certificates, f.observed)
                .is_err()
        );
    }
}

fn exercise_attribution(guard: &MemoryGuard, f: &Fixtures) {
    use ds_domain::x509::X509Snapshot;

    let check = |name, root: &[u8], issuer: &[u8]| {
        let header = json!({"schema_version":5,"leaf":0,"anchors":[2],"server_name":name,
        "crl_sizes":[root.len(), issuer.len()],"references":{
            "stores":[[9,1],[10,2]],"deployments":[[11,0],[12,1],[13,3]]
        }});
        f.inspect_request(guard, &f.certificates, &header, &[root, issuer])
            .unwrap()
    };
    let verified = check(NAME, &f.root_clear, &f.issuer_clear);
    let saved = verified.snapshot.unwrap();
    assert!(verified.graph.is_some());
    let evidence = saved.revocation_evidence().unwrap();
    assert_eq!(evidence.path, [0, 1, 2]);
    assert_eq!(
        evidence
            .checks
            .iter()
            .map(|check| check.list)
            .collect::<Vec<_>>(),
        [1, 0]
    );
    assert_eq!(evidence.checks[0].this_update, f.observed);
    assert_eq!(verified.report.revocation_evidence.as_ref(), Some(evidence));
    assert!(saved.revocation_report().unwrap().verified);
    assert!(saved.revocation_report().unwrap().revoked.is_empty());

    for (root, issuer, expected, deployments) in [
        (
            f.root_clear.as_slice(),
            f.issuer_revoked.as_slice(),
            0,
            &[(11, 0)][..],
        ),
        (&f.root_revoked, &f.issuer_clear, 1, &[(11, 0), (12, 1)][..]),
    ] {
        let rejected = check(NAME, root, issuer);
        assert_eq!(rejected.report.validation, ServerValidation::Revoked);
        assert!(rejected.graph.is_none());
        let snapshot = rejected.snapshot.unwrap();
        assert!(snapshot.verified_path().is_none());
        let encoded = snapshot.encode().unwrap();
        assert!(!String::from_utf8_lossy(&encoded).contains("canary"));
        let replay = X509Snapshot::decode_stored(&encoded).unwrap();
        let report = replay.revocation_report().unwrap();
        assert!(!report.verified);
        assert_eq!(report.revoked.len(), 1);
        let finding = &report.revoked[0];
        assert_eq!(finding.check.certificate, expected);
        assert_eq!(finding.path_positions, &evidence.path[..=expected]);
        assert_eq!(finding.deployments, deployments);
        let graph = replay.graph().unwrap();
        assert!(graph
            .graph()
            .relationships
            .iter()
            .all(|edge| edge.confidence != ds_domain::graph::Confidence::Confirmed));
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|observation| observation.rule_id == "x509.crl.revoked.v1"
                && observation.subject_id == format!("version.{expected}")));
    }

    let mismatched = check(
        "mismatch-canary.synthetic.invalid",
        &f.root_clear,
        &f.issuer_revoked,
    );
    assert_eq!(mismatched.report.validation, ServerValidation::Revoked);
    assert!(mismatched.snapshot.is_none() && mismatched.report.revocation_evidence.is_none());
    for (root, issuer) in [
        (f.root_expired.as_slice(), f.issuer_revoked.as_slice()),
        (&f.root_revoked, &f.wrong_signature),
    ] {
        let rejected = check(NAME, root, issuer);
        assert!(rejected.snapshot.is_none() && rejected.report.revocation_evidence.is_none());
        assert!(rejected.graph.is_none());
    }
}
