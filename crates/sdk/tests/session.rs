#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::graph::{decode, ValidationMode::*};
    use ds_sdk::{Filter, Session};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let domain = "domain.synthetic";
    let g = decode(
        include_bytes!("../../../fixtures/graph-v1.json"),
        domain,
        Synthetic,
    )
    .unwrap();
    assert!(Session::bind(&guard, &g, "domain.other", Synthetic).is_none());
    assert!(Session::bind(&guard, &g, domain, Catalog).is_none());
    let session = Session::bind(&guard, &g, domain, Synthetic).unwrap();
    let response = session.coverage();
    assert!(response.synthetic && response.schema_version == 1 && !response.result.is_empty());
    for name in [
        "file:///tmp/x",
        "https://example.invalid",
        "<script>",
        "../",
        "x\n",
    ] {
        assert!(session
            .catalog(Filter {
                kind: None,
                asset_type: None,
                id_prefix: Some(name),
                after_id: None,
                limit: 10
            })
            .is_none());
        assert!(session.impact(name, Default::default()).is_none());
    }
    assert!(session
        .catalog(Filter {
            kind: None,
            asset_type: None,
            id_prefix: None,
            after_id: None,
            limit: 1001
        })
        .is_none());
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
