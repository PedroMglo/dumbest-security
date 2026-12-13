#![forbid(unsafe_code)]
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
    let key = KeyPair::generate().unwrap();
    let leaf_cert = leaf.signed_by(&key, &issuer).unwrap();
    let request = leaf.serialize_request(&key).unwrap();
    leaf.not_after = date_time_ymd(2027, 1, 1);
    let renewed = leaf.signed_by(&key, &issuer).unwrap();
    let mut pem = Vec::new();
    for cert in [&leaf_cert, &ca_cert, &cross, &root_cert, &decoy, &renewed] {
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
    (leaf_cert.der().to_vec(), request.der().to_vec(), pem)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_pki::{inspect, request_algorithm, Algorithm, Refusal, Window, MAX_BUNDLE};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let (mut leaf, mut request, pem) = fixtures();
    let guard = guard.restrict_to_memory().unwrap();
    let now = 1767225601;
    let bundle = inspect(&guard, &pem, now).unwrap();
    check_projection(&guard, &pem, now);
    let items = &bundle.certificates;
    assert_eq!(items.len(), 6);
    assert_eq!(items[0].matching_signers, [1, 2]);
    assert_eq!(items[0].identical_spki, [5]);
    assert_eq!(items[2].matching_signers, [3]);
    assert!(items[1].ca && items[1].self_signature_verified && !items[0].ca);
    assert!(!bundle.trust_evaluated && !bundle.revocation_checked);
    assert_eq!(items[0].alternative_names, 1);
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
    *request.last_mut().unwrap() ^= 1;
    assert!(request_algorithm(&guard, &request).is_err());
    assert_eq!(
        inspect(&guard, &[&pem[..], &pem[..]].concat(), now).err(),
        Some(Refusal::Duplicate)
    );
    let mut bad = pem.clone();
    bad.extend_from_slice(b"-----BEGIN PRIVATE KEY-----\n");
    assert!(inspect(&guard, &bad, now).is_err());
    for end in 0..leaf.len() {
        assert!(inspect(&guard, &leaf[..end], now).is_err());
    }
    leaf.push(0);
    assert!(inspect(&guard, &leaf, now).is_err());
    assert!(inspect(&guard, &[0; MAX_BUNDLE + 1], now).is_err());
    assert!(std::fs::File::open(".").is_err());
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
