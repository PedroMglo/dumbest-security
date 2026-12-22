#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "certificates/crl.rs"]
mod crl;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn fixtures() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    let params = |name: &str, ca: bool| {
        let mut p = CertificateParams::new(vec!["synthetic-canary.invalid".into()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.not_before = date_time_ymd(2025, 1, 1);
        p.not_after = date_time_ymd(2026, 1, 1);
        if ca {
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages.push(KeyUsagePurpose::KeyCertSign);
        }
        p
    };
    let root = params("root", true);
    let root_key = KeyPair::generate().unwrap();
    let root_cert = root.self_signed(&root_key).unwrap();
    let root_issuer = Issuer::new(root, root_key);
    let ca = params("intermediate", true);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let cross = ca.signed_by(&ca_key, &root_issuer).unwrap();
    let decoy = ca.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let mut leaf = params("synthetic-canary", false);
    leaf.extended_key_usages
        .push(rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    let key = KeyPair::generate().unwrap();
    let leaf_cert = leaf.signed_by(&key, &issuer).unwrap();
    let request = leaf.serialize_request(&key).unwrap();
    leaf.not_after = date_time_ymd(2027, 1, 1);
    let renewed = leaf.signed_by(&key, &issuer).unwrap();
    let pem = pem_bundle(&[&leaf_cert, &ca_cert, &cross, &root_cert, &decoy, &renewed]);
    (leaf_cert.der().to_vec(), request.der().to_vec(), pem)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn pem_bundle(certificates: &[&rcgen::Certificate]) -> Vec<u8> {
    let mut pem = Vec::new();
    for cert in certificates {
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in data_encoding::BASE64
            .encode(cert.der())
            .as_bytes()
            .chunks(64)
        {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    pem
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn policy_fixtures() -> Vec<u8> {
    use rcgen::{
        date_time_ymd, BasicConstraints, CertificateParams, CustomExtension, DnType,
        ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        NameConstraints,
    };
    let ca = |name| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params
    };
    let root = ca("synthetic-policy-root");
    let root_key = KeyPair::generate().unwrap();
    let root_cert = root.self_signed(&root_key).unwrap();
    let root = Issuer::new(root, root_key);
    let mut limited = ca("synthetic-limited-ca");
    limited.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    limited.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("safe.synthetic.invalid".into())],
        excluded_subtrees: vec![],
    });
    let limited_key = KeyPair::generate().unwrap();
    let limited_cert = limited.signed_by(&limited_key, &root).unwrap();
    let limited = Issuer::new(limited, limited_key);
    let leaf = |name: &str, usage| {
        let mut params = CertificateParams::new(vec![name.into()]).unwrap();
        params.not_before = date_time_ymd(2025, 1, 1);
        params.not_after = date_time_ymd(2026, 1, 1);
        params.extended_key_usages = vec![usage];
        params
    };
    let server = |name| leaf(name, ExtendedKeyUsagePurpose::ServerAuth);
    let good = server("svc.safe.synthetic.invalid");
    let leaf_key = KeyPair::generate().unwrap();
    let good_cert = good.signed_by(&leaf_key, &limited).unwrap();
    let outside = server("outside.synthetic.invalid")
        .signed_by(&leaf_key, &limited)
        .unwrap();
    let client = leaf(
        "svc.safe.synthetic.invalid",
        ExtendedKeyUsagePurpose::ClientAuth,
    )
    .signed_by(&leaf_key, &limited)
    .unwrap();
    let mut wrong_usage = ca("synthetic-wrong-usage");
    wrong_usage.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let wrong_key = KeyPair::generate().unwrap();
    let wrong_usage_cert = wrong_usage.signed_by(&wrong_key, &root).unwrap();
    let wrong_usage = Issuer::new(wrong_usage, wrong_key);
    let wrong_signer = good.signed_by(&leaf_key, &wrong_usage).unwrap();
    let nested = ca("synthetic-nested-ca");
    let nested_key = KeyPair::generate().unwrap();
    let nested_cert = nested.signed_by(&nested_key, &limited).unwrap();
    let nested = Issuer::new(nested, nested_key);
    let too_deep = good.signed_by(&leaf_key, &nested).unwrap();
    let ip = server("192.0.2.81").signed_by(&leaf_key, &root).unwrap();
    let mut unknown_extension = good.clone();
    let mut extension =
        CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 32473, 1], vec![5, 0]);
    extension.set_criticality(true);
    unknown_extension.custom_extensions.push(extension);
    let unknown_extension = unknown_extension.signed_by(&leaf_key, &root).unwrap();
    let mut no_signing = good;
    no_signing.key_usages = vec![KeyUsagePurpose::KeyEncipherment];
    let no_signing = no_signing.signed_by(&leaf_key, &root).unwrap();
    pem_bundle(&[
        &root_cert,
        &limited_cert,
        &good_cert,
        &outside,
        &client,
        &wrong_usage_cert,
        &wrong_signer,
        &nested_cert,
        &too_deep,
        &ip,
        &no_signing,
        &unknown_extension,
    ])
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::formats::Format;
    use ds_pki::der_format::recognize;
    use ds_pki::{inspect, request_algorithm, Algorithm, Refusal, Window, MAX_BUNDLE};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let (mut leaf, mut request, pem) = fixtures();
    let policies = policy_fixtures();
    let revocation = crl::fixtures();
    let guard = guard.restrict_to_memory().unwrap();
    let now = 1767225601;
    let bundle = inspect(&guard, &pem, now).unwrap();
    check_projection(&guard, &pem, now);
    check_context(&guard, &pem, now);
    check_server_trust(&guard, &pem, &policies, now);
    crl::exercise(&guard, &revocation);
    let items = &bundle.certificates;
    assert_eq!(items.len(), 6);
    assert_eq!(items[0].matching_signers, [1, 2]);
    assert_eq!(items[0].identical_spki, [5]);
    assert_eq!(items[2].matching_signers, [3]);
    assert!(items[1].ca && items[1].self_signature_verified && !items[0].ca);
    assert!(!bundle.trust_evaluated && !bundle.revocation_checked);
    assert_eq!(items[0].alternative_names, 1);
    let usage = items[0].extended_usage.as_ref().unwrap();
    assert!(usage.server_auth && !usage.client_auth && !usage.any);
    assert!(items[1].extended_usage.is_none());
    assert_eq!(items[0].window, Window::Expired);
    assert_eq!(items[5].window, Window::Within);
    let output = serde_json::to_string(&bundle).unwrap();
    assert!(
        !output.contains("canary") && !output.contains("BEGIN") && !output.contains("intermediate")
    );
    assert_eq!(
        inspect(&guard, &leaf, now - 1).unwrap().certificates[0].window,
        Window::Within
    );
    assert_eq!(
        inspect(&guard, &leaf, 0).unwrap().certificates[0].window,
        Window::Future
    );
    assert_eq!(request_algorithm(&guard, &request).unwrap(), Algorithm::Ec);
    assert_eq!(recognize(&request), Some(Format::CertificateRequestDer));
    assert_eq!(recognize(&leaf), Some(Format::CertificateDer));
    *request.last_mut().unwrap() ^= 1;
    assert!(request_algorithm(&guard, &request).is_err());
    assert_eq!(recognize(&request), Some(Format::CertificateRequestDer));
    assert_eq!(
        inspect(&guard, &[&pem[..], &pem[..]].concat(), now).err(),
        Some(Refusal::Duplicate)
    );
    let mut bad = pem.clone();
    bad.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    assert!(inspect(&guard, &bad, now).is_err());
    for end in 0..leaf.len() {
        assert!(inspect(&guard, &leaf[..end], now).is_err());
        assert_eq!(recognize(&leaf[..end]), None);
    }
    leaf.push(0);
    assert!(inspect(&guard, &leaf, now).is_err());
    assert_eq!(recognize(&leaf), None);
    assert!(inspect(&guard, &[0; MAX_BUNDLE + 1], now).is_err());
    assert!(std::fs::File::open(".").is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_server_trust(guard: &ds_isolation::MemoryGuard, pem: &[u8], policies: &[u8], now: i64) {
    use ds_domain::graph::{validate, Confidence, Relation, ValidationMode};
    use ds_pki::{inspect_synthetic_server, ServerValidation};
    let name = "synthetic-canary.invalid";
    let verify = |bundle: &[u8], leaf, anchors: &[usize], server_name: &str, at| {
        let header = serde_json::to_vec(&serde_json::json!({"schema_version":1,"leaf":leaf,"anchors":anchors,"server_name":server_name})).unwrap();
        inspect_synthetic_server(guard, &header, bundle, at).unwrap()
    };
    let result = verify(pem, 0, &[4, 3], name, now - 1);
    assert_eq!(
        result.report.validation,
        ServerValidation::Verified {
            path: vec![0, 2, 3]
        }
    );
    assert!(!result.report.revocation_checked);
    let graph = result.graph.unwrap();
    let edges = &graph.graph().relationships;
    assert_eq!(edges.len(), 2);
    assert!(edges.iter().all(
        |edge| edge.confidence == Confidence::Confirmed && edge.relation == Relation::SignedBy
    ));
    assert_eq!(edges[0].to_id, "version.2");
    assert_eq!(edges[1].to_id, "version.3");
    assert!(validate(
        graph.graph().clone(),
        graph.domain(),
        ValidationMode::Catalog
    )
    .is_err());
    for output in [
        serde_json::to_string(&result.report).unwrap(),
        serde_json::to_string(graph.graph()).unwrap(),
    ] {
        for forbidden in [
            name,
            "intermediate",
            "BEGIN CERTIFICATE",
            "synthetic-policy-root",
        ] {
            assert!(!output.contains(forbidden));
        }
    }
    assert_eq!(
        verify(pem, 0, &[1], name, now - 1).report.validation,
        ServerValidation::Verified { path: vec![0, 1] }
    );
    for (anchors, name, at, expected) in [
        (&[4][..], name, now - 1, ServerValidation::PathRejected),
        (&[2][..], name, now - 1, ServerValidation::AnchorRejected),
        (&[3][..], name, now, ServerValidation::AnchorRejected),
        (
            &[3][..],
            "mismatch.invalid",
            now - 1,
            ServerValidation::NameMismatch,
        ),
    ] {
        let result = verify(pem, 0, anchors, name, at);
        assert_eq!(result.report.validation, expected);
        assert!(result.graph.is_none());
    }
    let allowed = "svc.safe.synthetic.invalid";
    assert_eq!(
        verify(policies, 2, &[0], allowed, now - 1)
            .report
            .validation,
        ServerValidation::Verified {
            path: vec![2, 1, 0]
        }
    );
    assert_eq!(
        verify(policies, 9, &[0], "192.0.2.81", now - 1)
            .report
            .validation,
        ServerValidation::Verified { path: vec![9, 0] }
    );
    assert_eq!(
        verify(policies, 9, &[0], "192.0.2.82", now - 1)
            .report
            .validation,
        ServerValidation::NameMismatch
    );
    for (index, name) in [
        (3, "outside.synthetic.invalid"),
        (4, allowed),
        (6, allowed),
        (8, allowed),
        (10, allowed),
        (11, allowed),
    ] {
        assert_eq!(
            verify(policies, index, &[0], name, now - 1)
                .report
                .validation,
            ServerValidation::PathRejected
        );
    }
    assert_eq!(
        verify(policies, 2, &[0], allowed, now).report.validation,
        ServerValidation::PathRejected
    );

    for invalid in [
        r#"{"schema_version":1,"leaf":0,"anchors":[],"server_name":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[0],"server_name":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[3,3],"server_name":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":6,"anchors":[3],"server_name":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[6],"server_name":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[3],"server_name":"https://synthetic.invalid"}"#,
        r#"{"schema_version":1,"leaf":0,"anchors":[3],"server_name":"synthetic.invalid","store":"canary"}"#,
    ] {
        assert!(inspect_synthetic_server(guard, invalid.as_bytes(), pem, now - 1).is_err());
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_projection(guard: &ds_isolation::MemoryGuard, pem: &[u8], now: i64) {
    use ds_domain::graph::{validate, Confidence, Relation, ValidationMode};
    use ds_governance::{evaluate, Rule};
    use ds_pki::inspect_synthetic_graph;
    let graph = inspect_synthetic_graph(guard, pem, now - 1).unwrap();
    let g = graph.graph();
    assert!(graph.has_incomplete_coverage());
    assert_eq!(g.nodes.len(), 19);
    assert_eq!(g.observations.len(), 6);
    assert!(g
        .relationships
        .iter()
        .all(|r| r.confidence == Confidence::Inferred
            && r.relation == Relation::SignedBy
            && r.observation_ids.len() == 2));
    assert_eq!(
        g.relationships
            .iter()
            .filter(|r| r.from_id == "version.0")
            .count(),
        2
    );
    let impact = ds_lineage::impact(&graph, "version.3", Default::default()).unwrap();
    for id in ["version.2", "version.0", "version.5"] {
        assert!(impact
            .reached
            .iter()
            .any(|r| r.id == id && !r.confirmed_path_found));
    }
    assert!(!impact.reached.iter().any(|r| r.id == "version.4"));
    let expired = |at| {
        evaluate(&graph, at, Default::default())
            .unwrap()
            .findings
            .into_iter()
            .filter(|f| f.rule == Rule::CertificateRecordedEndPassed)
            .count()
    };
    assert_eq!(expired("2026-01-01T00:00:00Z"), 0);
    assert_eq!(expired("2026-01-01T00:00:01Z"), 5);
    assert!(validate(g.clone(), graph.domain(), ValidationMode::Catalog).is_err());
    let transport = serde_json::to_string(g).unwrap();
    for forbidden in ["canary", "intermediate", "BEGIN", "root", "invalid"] {
        assert!(!transport.contains(forbidden));
    }
    assert!(inspect_synthetic_graph(guard, pem, i64::MAX).is_err());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_context(guard: &ds_isolation::MemoryGuard, pem: &[u8], now: i64) {
    use ds_domain::graph::{validate, Confidence, Relation, ValidationMode};
    let bind = |ctx: &[u8]| ds_pki::inspect_synthetic_context(guard, pem, now, ctx);
    let ctx = br#"{"schema_version":1,"stores":[[7,3],[7,1]],"deployments":[[7,0],[8,5]]}"#;
    let graph = bind(ctx).unwrap();
    let g = graph.graph();
    assert_eq!(g.scan_runs.len(), 3);
    assert_eq!(
        g.relationships
            .iter()
            .filter(|r| r.relation == Relation::References && r.confidence == Confidence::Declared)
            .count(),
        4
    );
    assert!(validate(g.clone(), graph.domain(), ValidationMode::Catalog).is_err());
    let impact = |id: &str, at: &str| {
        ds_lineage::timeline::impact_at(&graph, id, at, None, Default::default())
            .unwrap()
            .reached
    };
    let at = "2026-01-01T00:00:01Z";
    let leaf = impact("version.0", at);
    assert!(leaf
        .iter()
        .any(|r| r.id == "deployment.7" && !r.confirmed_path_found));
    assert!(!leaf.iter().any(|r| r.id == "deployment.8"));
    assert!(!impact("version.0", "2026-01-01T00:00:00Z")
        .iter()
        .any(|r| r.id == "deployment.7"));
    let root = impact("version.3", at);
    for id in ["store.7", "deployment.7", "deployment.8"] {
        assert!(root.iter().any(|r| r.id == id && !r.confirmed_path_found));
    }
    assert!(!serde_json::to_string(g).unwrap().contains("canary"));
    for end in 0..ctx.len() {
        assert!(bind(&ctx[..end]).is_err());
    }
    for invalid in [
        r#"{"schema_version":1,"stores":[[1,6]],"deployments":[]}"#,
        r#"{"schema_version":1,"stores":[[1,1],[1,1]],"deployments":[]}"#,
        r#"{"schema_version":2,"stores":[[1,1]],"deployments":[]}"#,
        r#"{"schema_version":1,"stores":[],"deployments":[[0,1]]}"#,
        r#"{"schema_version":1,"stores":[],"deployments":[[2,1]],"url":"synthetic.invalid"}"#,
        r#"{"schema_version":1,"stores":[],"stores":[[1,1]],"deployments":[]}"#,
        r#"[1,[],[[1,1]]]"#,
        r#"{"schema_version":1,"stores":[],"deployments":[["1",1]]}"#,
    ] {
        assert!(bind(invalid.as_bytes()).is_err());
    }
    assert!(bind(&[b' '; 4097]).is_err());
    let many = (1..=65).map(|id| (id, 0)).collect::<Vec<_>>();
    let data =
        serde_json::to_vec(&serde_json::json!({"schema_version":1,"stores":many,"deployments":[]}))
            .unwrap();
    assert_eq!(bind(&data).err(), Some(ds_pki::Refusal::Size));
}
