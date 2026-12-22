#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_local_identity_snapshot(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::identity_lineage::snapshot::{Context, IdentitySnapshot};
    let local = IdentitySnapshot::new(
        Context {
            asset: 7,
            effective_ns: 1,
            through: 0,
            after: 0,
            next_after: None,
            references_through: None,
        },
        Vec::new(),
        Vec::new(),
    )
    .unwrap()
    .with_local_catalog()
    .unwrap();
    let graph = local.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, graph.domain(), graph.mode()).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_identity_snapshot(local.context());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Local catalog identity snapshot")));
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Synthetic identity snapshot")));
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::{
        credential_reuse::ReuseSnapshot,
        formats::FormatSnapshot,
        graph::{decode, ValidationMode::Synthetic},
        identity_lineage::snapshot::{comparison::ComparisonSnapshot, IdentitySnapshot},
        keepass::KeepassSnapshot,
        scan_lineage::ScanLineage,
    };
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let domain = "domain.synthetic";
    let g = decode(
        include_bytes!("../../../fixtures/graph-v1.json"),
        domain,
        Synthetic,
    )
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &g, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    let snapshot = ds_domain::kubernetes::Snapshot::decode(include_bytes!(
        "../../../fixtures/kubernetes-snapshot-v1.json"
    ))
    .unwrap();
    let inspection = ds_sdk::kubernetes::inspect(&snapshot).unwrap();
    let session = ds_sdk::Session::bind(&guard, &inspection.graph, domain, Synthetic).unwrap();
    let mut kubernetes = ds_desktop::Explorer::new(session).with_kubernetes(inspection.findings);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| kubernetes.show(ctx));
    let mut output = ctx.run(backdrop(960.), |ctx| kubernetes.show(ctx));
    assert!(output.platform_output.commands.is_empty());
    for expected in [
        "Synthetic Kubernetes snapshot",
        "Kubernetes references",
        "3 Secrets · 2 workloads · 2 unresolved",
        "Key not declared",
        "Secret not supplied",
        "Projected volume",
        "Image pull",
        "Inferred",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Unresolved only"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        output = ctx.run(input, |ctx| kubernetes.show(ctx));
    }
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Key not declared")));
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Image pull")));
    let ingress = ds_domain::kubernetes::Snapshot::decode(include_bytes!(
        "../../../fixtures/kubernetes-ingress-tls-v2.json"
    ))
    .unwrap()
    .with_recorded_sources(ds_domain::formats::lineage::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 12,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        ordinals: vec![0, 2],
    })
    .unwrap()
    .with_object_sources(ds_domain::kubernetes::ObjectSources {
        secrets: vec![0, 0],
        workloads: vec![1, 1, 1],
    })
    .unwrap()
    .with_tls_certificates(vec![ds_domain::kubernetes::TlsCertificates {
        secret: ds_domain::kubernetes::Id::new(1).unwrap(),
        certificate_key: Some(ds_domain::kubernetes::Id::new(1).unwrap()),
        evidence: ds_domain::kubernetes::TlsEvidence::Observed {
            certificates: vec![ds_domain::x509::CertificateValidity {
                not_before: 1_767_225_600,
                not_after: 1_769_904_000,
            }],
        },
    }])
    .unwrap();
    let inspection = ds_sdk::kubernetes::inspect(&ingress).unwrap();
    let session = ds_sdk::Session::bind(&guard, &inspection.graph, domain, Synthetic).unwrap();
    let mut kubernetes = ds_desktop::Explorer::new(session).with_kubernetes(inspection.findings);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| kubernetes.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| kubernetes.show(ctx));
    for label in [
        "Ingress TLS",
        "2 Secrets · 3 workloads · 1 unresolved",
        "Secret not supplied",
        "Capture 12 · 2 source files",
        "occ.00002",
        "Secret occ.00000",
        "TLS certificates",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "TLS certificates"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let _ = ctx.run(input, |ctx| kubernetes.show(ctx));
    }
    let output = ctx.run(backdrop(960.), |ctx| kubernetes.show(ctx));
    for label in [
        "certificate.1.1",
        "Certificate field 1",
        "Expired · 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    check_kubernetes_tls_changes(&guard, &ingress);
    check_kubernetes_registry_evidence(&guard);
    check_kubernetes_inherited_pull(&guard);

    let comparison = ds_domain::kubernetes::comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/kubernetes-comparison-v1.json"
    ))
    .unwrap();
    let [earlier, later] = comparison.endpoints();
    let earlier = ds_sdk::kubernetes::inspect(earlier).unwrap();
    let later = ds_sdk::kubernetes::inspect(later).unwrap();
    let before_session = ds_sdk::Session::bind(&guard, &earlier.graph, domain, Synthetic).unwrap();
    let after_session = ds_sdk::Session::bind(&guard, &later.graph, domain, Synthetic).unwrap();
    let mut view = ds_desktop::KubernetesComparison::new(
        ds_sdk::kubernetes::comparison::compare(&comparison).unwrap(),
        [
            ds_desktop::Explorer::new(before_session).with_kubernetes(earlier.findings),
            ds_desktop::Explorer::new(after_session).with_kubernetes(later.findings),
        ],
    );
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    let mut output = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    assert!(output.platform_output.commands.is_empty());
    for expected in [
        "Kubernetes comparison",
        "Matched workloads 1 · Unchanged references 2",
        "Revised reference",
        "Observed earlier only",
        "Observed later only",
        "Key not declared",
        "Secret not supplied",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Later capture"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        output = ctx.run(input, |ctx| view.show_window(ctx));
    }
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Kubernetes references")));
    let ctx = egui::Context::default();
    let page = ds_domain::triage::Page::decode(include_bytes!(
        "../../../fixtures/triage-snapshot-v1.json"
    ))
    .unwrap();
    let mut triage = ds_desktop::CatalogTriage::new(page);
    let _ = ctx.run(backdrop(760.), |ctx| triage.show_window(ctx));
    let rendered = ctx.run(backdrop(760.), |ctx| triage.show_window(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Catalog triage",
        "Scan 3 · Partial coverage",
        "symlink × 1",
        "Identity withdrawn (event 2)",
        "Review from an earlier scan",
        "Recorded size or profile changed",
        "Next cursor 3:1",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let original = ds_domain::triage::Page::decode(include_bytes!(
        "../../../fixtures/triage-snapshot-v1.json"
    ))
    .unwrap();
    let page = ds_domain::triage::Page::new_filtered(
        original.effective_ns,
        original.cutoffs,
        Some(ds_domain::snapshot::Profile::Dotenv),
        original.after,
        original.next_after,
        original.items,
    )
    .unwrap();
    let mut triage = ds_desktop::CatalogTriage::from_snapshot(page, false);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(420.), |ctx| triage.show_window(ctx));
    let rendered = ctx.run(backdrop(420.), |ctx| triage.show_window(ctx));
    assert!(rendered
        .shapes
        .iter()
        .any(|clip| { has_text(&clip.shape, "Filename profile dotenv") }));
    assert!(rendered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Local catalog")));
    assert!(!rendered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Synthetic")));
    let ctx = egui::Context::default();
    let (page, identity_graph) = IdentitySnapshot::decode(include_bytes!(
        "../../../fixtures/identity-snapshot-v1.json"
    ))
    .unwrap();
    check_occurrence_window();
    check_local_identity_snapshot(&guard);
    check_occurrence_comparison_window();
    check_asset_history_window();
    check_capture_comparison_window();
    check_certificate_comparison(&guard);
    check_certificate_revocation();
    check_format_lineage(&guard);
    check_format_evidence_refinement(&guard);
    check_systemd_comparison();
    check_compose_comparison();
    check_file_object_history();
    check_move_review();
    check_unprofiled_inventory(&guard);
    check_occurrence_format_review();
    check_occurrence_format_history();
    check_paired_occurrence_formats();
    check_capture_format_impact();
    check_capture_coverage();
    check_partition_summary();
    check_partition_review();
    check_partition_location_comparison();
    check_partition_read_gaps();
    check_partition_readiness_profile_filter();
    check_partition_credential_survey();
    check_capture_impact_comparison();
    check_format_reconciliation();
    check_reuse_review();
    check_recorded_reuse_review();
    check_recorded_reuse();
    let session = ds_sdk::Session::bind(&guard, &identity_graph, domain, Synthetic).unwrap();
    let mut identity = ds_desktop::Explorer::new(session).with_identity_snapshot(page);
    let _ = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    assert!(output.platform_output.commands.is_empty());
    for expected in [
        "Synthetic identity snapshot",
        "Identity sequence 3",
        "workload.1.17",
        "Possible path",
        "Partial evidence coverage",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let page = IdentitySnapshot::decode_page(include_bytes!(
        "../../../fixtures/identity-snapshot-v2.json"
    ))
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &page.graph, domain, Synthetic).unwrap();
    let mut identity = ds_desktop::Explorer::new(session)
        .with_identity_snapshot(page.context)
        .with_identity_format_evidence(page.formats.unwrap());
    assert!(identity.select("occ.1.00000"));
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    for expected in [
        "Format sequence 5",
        "Declared format evidence",
        "Effective 2023-11-14T22:13:23+00:00",
        "Sample 0 · 2023-11-14T22:13:22Z · Rules v10",
        "Prefix only",
        "kdbx-header",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    assert!(identity.select("occ.1.00001"));
    let output = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Format evidence withdrawn")));
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "kdbx-header")));
    identity.set_view(ds_desktop::View::Overview);
    let output = ctx.run(backdrop(960.), |ctx| identity.show(ctx));
    let mut click = |output: &egui::FullOutput, label| {
        let pos = output
            .shapes
            .iter()
            .filter_map(|clip| text_position(&clip.shape, label))
            .find(|pos| label != "occ.1.00000" || pos.x > 260.0)
            .unwrap_or_else(|| panic!("missing {label}"));
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| identity.show(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| identity.show(ctx));
        }
        ctx.run(backdrop(960.), |ctx| identity.show(ctx))
    };
    let output = click(&output, "Filter declared evidence");
    let output = click(&output, "kdbx-header");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.1.00000")));
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.1.00001")));
    let output = click(&output, "Evidence impact");
    for label in [
        "Matching occurrences · 1   Declared workloads · 1",
        "workload.1.19",
        "reference.1.19.00000",
        "version.7.5 · Format declaration 4",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.17")));
    let output = click(&output, "occ.1.00000");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Sample 0 · 2023-11-14T22:13:22Z · Rules v10")));
    let output = click(&output, "kdbx-header");
    let output = click(&output, "All catalog items");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.1.00001")));
    let page = IdentitySnapshot::decode_page(include_bytes!(
        "../../../fixtures/identity-snapshot-v2.json"
    ))
    .unwrap();
    let formats = ds_sdk::VerifiedOccurrences::new(
        7,
        vec![
            ds_domain::file_objects::history::VerifiedFormatObservation {
                sequence: 7,
                capture: 1,
                ordinal: 1,
                sample: ds_domain::formats::SampleEvidence {
                    position: 0,
                    observed_at: "2023-11-14T22:13:25Z".into(),
                    rule_version: ds_domain::formats::RULE_VERSION,
                    prefix_only: true,
                    extended_state_read: false,
                    terraform_resources: None,
                    registry_auth: None,
                    observations: vec!["sqlite-header", "prefix-sample"],
                },
            },
        ],
    )
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &page.graph, domain, Synthetic).unwrap();
    let mut verified = ds_desktop::Explorer::new(session)
        .with_identity_snapshot(page.context)
        .with_identity_format_evidence(page.formats.unwrap())
        .with_verified_formats(formats);
    verified.set_view(ds_desktop::View::VerifiedFormatImpact);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| verified.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| verified.show(ctx));
    assert!(output.platform_output.commands.is_empty());
    for label in [
        "Verified format impact",
        "Observed · 1 of 2   Prefix only · 1   Observation cutoff · 7",
        "Matching occurrences · 1   Declared workloads · 1",
        "workload.1.17",
        "reference.1.17.00001",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.19")));
    let comparison = ComparisonSnapshot::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v1.json"
    ))
    .unwrap();
    let result = ds_sdk::identity_impact::ComparisonImpact::from_snapshot(&comparison).unwrap();
    let changes = result.changes.as_ref().unwrap();
    assert_eq!(changes.gained, ["workload.1.19"]);
    assert_eq!(changes.lost, ["version.7.5", "workload.1.17"]);
    let mut comparison = ds_desktop::IdentityComparison::from_snapshot(comparison).unwrap();
    let _ = ctx.run(backdrop(650.), |ctx| comparison.show_window(ctx));
    let mut rendered = ctx.run(backdrop(650.), |ctx| comparison.show_window(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Identity impact comparison",
        "Gained",
        "Lost",
        "workload.1.19",
        "workload.1.17",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let click_comparison = |ctx: &egui::Context,
                            comparison: &mut ds_desktop::IdentityComparison,
                            prior: &egui::FullOutput,
                            label: &str| {
        let pos = prior
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap_or_else(|| panic!("missing comparison control {label}"));
        for pressed in [true, false] {
            let mut input = backdrop(650.);
            input.events = vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ];
            let _ = ctx.run(input, |ctx| comparison.show_window(ctx));
        }
        ctx.run(backdrop(650.), |ctx| comparison.show_window(ctx))
    };
    for (tab, visible, excluded) in [
        ("Earlier impact", "workload.1.17", "workload.1.19"),
        ("Later impact", "workload.1.19", "workload.1.17"),
        ("Assertion changes", "Later only", "Path changed"),
    ] {
        rendered = click_comparison(&ctx, &mut comparison, &rendered, tab);
        assert!(rendered
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, visible)));
        assert!(!rendered
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, excluded)));
    }
    for expected in [
        "Earlier only",
        "Evidence changed",
        "references",
        "workload.1.19",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let expanded = click_comparison(
        &ctx,
        &mut comparison,
        &rendered,
        "Evidence · Earlier 1 · Later 0",
    );
    let detail = click_comparison(&ctx, &mut comparison, &expanded, "reference.1.17.00001");
    assert!(detail.platform_output.commands.is_empty());
    for expected in [
        "Assertion evidence",
        "Observed 2023-11-14T22:13:23+00:00",
        "Effective until 2023-11-14T22:13:25+00:00",
        "declaration.1.17.00001",
        "filename.1.1",
        "Assertion absent from the supplied impact paths",
    ] {
        assert!(
            detail
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let changes = click_comparison(&ctx, &mut comparison, &detail, "Changes");
    let path = click_comparison(&ctx, &mut comparison, &changes, "workload.1.19");
    for expected in [
        "Dependency paths",
        "Shortest possible route",
        "3 hops",
        "version.7.8",
        "occ.1.00000",
        "reference.1.19.00000",
        "No path to this node in the supplied evidence",
    ] {
        assert!(
            path.shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let from_path = click_comparison(&ctx, &mut comparison, &path, "reference.1.19.00000");
    assert!(from_path
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "declaration.1.19.00000")));
    let workloads = click_comparison(&ctx, &mut comparison, &from_path, "Workload versions");
    for expected in [
        "References recorded earlier only",
        "References recorded later only",
        "workload.1.17",
        "workload.1.19",
        "version.7.8",
    ] {
        assert!(
            workloads
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let support = click_comparison(&ctx, &mut comparison, &workloads, "Supporting assertions");
    assert!(support
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Reference ended 2023-11-14T22:13:25+00:00")));
    let evidence = click_comparison(&ctx, &mut comparison, &support, "reference.1.17.00001");
    assert!(evidence
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Effective until 2023-11-14T22:13:25+00:00")));
    let comparison = ComparisonSnapshot::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v2.json"
    ))
    .unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let mut comparison = ds_desktop::IdentityComparison::from_snapshot(comparison).unwrap();
    let _ = ctx.run(backdrop(650.), |ctx| comparison.show_window(ctx));
    let initial = ctx.run(backdrop(650.), |ctx| comparison.show_window(ctx));
    let rendered = click_comparison(&ctx, &mut comparison, &initial, "Format changes");
    for expected in [
        "Format sequence 6",
        "Membership changed",
        "Evidence withdrawn",
        "occ.1.00001",
        "credential-pattern-http-bearer",
        "credential-value-reference",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let workloads = click_comparison(&ctx, &mut comparison, &rendered, "Workload versions");
    let labels = click_comparison(
        &ctx,
        &mut comparison,
        &workloads,
        "Filter workload evidence",
    );
    let filtered = click_comparison(&ctx, &mut comparison, &labels, "credential-value-reference");
    for label in [
        "Matching references earlier only",
        "No matching reference",
        "workload.1.17",
    ] {
        assert!(
            filtered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.19")));
    let support = click_comparison(&ctx, &mut comparison, &filtered, "Supporting assertions");
    for label in [
        "Format declaration 4",
        "Format declaration changed",
        "Withdrawn",
    ] {
        assert!(
            support
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let report = ComparisonSnapshot::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v3.json"
    ))
    .unwrap();
    let mut verified = ds_desktop::IdentityComparison::from_snapshot(report).unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let _ = ctx.run(backdrop(900.), |ctx| verified.show_window(ctx));
    let screen = ctx.run(backdrop(900.), |ctx| verified.show_window(ctx));
    let screen = click_comparison(&ctx, &mut verified, &screen, "Workload versions");
    let menu = click_comparison(&ctx, &mut verified, &screen, "Filter workload evidence");
    let filtered = click_comparison(&ctx, &mut verified, &menu, "sqlite-header");
    assert!(filtered.platform_output.commands.is_empty());
    for label in [
        "Verified observation sequence 7",
        "Verified · sqlite-header",
        "Earlier · 1 of 2 observed · 1 prefix only",
        "Matching references earlier only",
        "workload.1.17",
    ] {
        assert!(
            filtered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.19")));
    let support = click_comparison(&ctx, &mut verified, &filtered, "Supporting assertions");
    assert!(support.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "Verified observation 7 · 2023-11-14T22:13:26Z · File prefix"
    )));
    let labels = click_comparison(&ctx, &mut verified, &support, "No second label");
    let paired = click_comparison(&ctx, &mut verified, &labels, "prefix-sample");
    assert!(paired
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.17")));
    let dated = click_comparison(
        &ctx,
        &mut verified,
        &paired,
        "Only samples observed by each effective time",
    );
    for label in [
        "Earlier · 1 observed after the effective time",
        "Later · 1 observed after the effective time",
    ] {
        assert!(
            dated.shapes.iter().any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!dated
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.1.17")));
    let report = ComparisonSnapshot::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v4.json"
    ))
    .unwrap();
    let mut reviewed = ds_desktop::IdentityComparison::from_snapshot(report).unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let _ = ctx.run(backdrop(900.), |ctx| reviewed.show_window(ctx));
    let output = ctx.run(backdrop(900.), |ctx| reviewed.show_window(ctx));
    let workloads = click_comparison(&ctx, &mut reviewed, &output, "Workload versions");
    for label in [
        "Workload reviews · 1",
        "Referenced versions changed",
        "Reviewed workload pair",
        "workload.1.17",
        "workload.2.19",
        "Different recorded location",
        "2023-11-14T22:13:29+00:00",
    ] {
        assert!(
            workloads
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let paths = click_comparison(&ctx, &mut reviewed, &workloads, "workload.2.19");
    assert!(paths
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "reference.2.19.00001")));
    let report = ComparisonSnapshot::decode(include_bytes!(
        "../../../fixtures/identity-comparison-v5.json"
    ))
    .unwrap();
    let mut extended = ds_desktop::IdentityComparison::from_snapshot(report).unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let _ = ctx.run(backdrop(900.), |ctx| extended.show_window(ctx));
    let screen = ctx.run(backdrop(900.), |ctx| extended.show_window(ctx));
    let decisions = click_comparison(&ctx, &mut extended, &screen, "Membership decisions");
    for expected in [
        "Recorded withdrawal",
        "Event 3 · Sequence 3",
        "No effective declaration",
    ] {
        assert!(
            decisions
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    for id in ["asset.a", "v.ca", "v.leaf", "workload.demo"] {
        assert!(explorer.select(id));
        for invalid in [
            "https://example.invalid",
            "file:///tmp/x",
            "<script>",
            "../",
        ] {
            assert!(!explorer.select(invalid));
        }
        use ds_desktop::View;
        assert!(!explorer.evaluate("invalid"));
        assert!(explorer.evaluate("2026-01-02T00:00:00Z"));
        let (a, b) = ("2025-12-31T23:59:59Z", "2026-01-01T00:00:00Z");
        assert!(explorer.comparison().is_none());
        for invalid in [
            "file:///tmp/x",
            "<script>",
            "2026-02-29T00:00:00Z",
            &"x".repeat(4096),
        ] {
            assert!(explorer.compare(a, b, None));
            assert!(!explorer.compare(a, b, Some(invalid)));
            assert!(explorer.comparison().is_none());
        }
        assert!(!explorer.compare(b, a, None));
        assert!(explorer.compare(a, b, Some(a)));
        assert!(explorer.comparison().unwrap().gained.is_empty());
        assert!(explorer.compare(a, b, None));
        if id == "asset.a" {
            assert_eq!(explorer.comparison().unwrap().gained, ["workload.demo"]);
        }
        for view in [
            View::Overview,
            View::Lineage,
            View::Impact,
            View::Timeline,
            View::Review,
        ] {
            for width in [580., 960.] {
                explorer.set_view(view);
                let output = ctx.run(backdrop(width), |ctx| explorer.show(ctx));
                assert!(output.platform_output.commands.is_empty());
                assert!(!ctx
                    .tessellate(output.shapes, output.pixels_per_point)
                    .is_empty());
            }
        }
        assert!(explorer.select("asset.a"));
        assert!(explorer.comparison().is_none());
    }

    let formats = FormatSnapshot::decode(
        br#"{
        "schema_version":1,
        "rule_version":5,
        "observed_at":"2026-01-03T00:00:00Z",
        "samples":[["yaml",true],["opaque",false]]
    }"#,
    )
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &formats, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("sample.00"));
    explorer.set_view(ds_desktop::View::Overview);
    let output = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(output.platform_output.commands.is_empty());
    assert!(output.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "Synthetic format observations")
    }));

    let tree = FormatSnapshot::decode(
        br#"{
        "schema_version":3,
        "rule_version":9,
        "observed_at":"2026-01-03T00:00:00Z",
        "samples":[["yaml",true],["ssh_authorized_keys",false]],
        "tree_coverage":{"entries_visited":4,"files_classified":2,"skipped_oversized":1,"skipped_sample_limit":0},
        "credential_value_kinds":[6,0],
        "filename":{"registry_version":2,"profiles":["structured-config",null]}
    }"#,
    )
    .unwrap();
    let graph = tree.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic)
        .unwrap()
        .with_tree_coverage(tree.tree_coverage());
    let mut explorer = ds_desktop::Explorer::new(session);
    let output = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    for label in [
        "4 entries visited · 2 files sampled",
        "Skipped due to file size · 1",
        "Filename observations",
        "structured-config",
        "Synthetic format observations",
        "ssh-authorized-keys",
        "Samples with reference-shaped values",
        "Samples with literal-shaped values",
    ] {
        assert!(output.shapes.iter().any(|clip| {
            matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == label)
        }));
    }

    let prefixes = ds_domain::formats::FormatSnapshot::decode(
        br#"{
        "schema_version":4,"rule_version":10,"observed_at":"2026-01-03T00:00:00Z",
        "samples":[["kdbx_header",false],["unrecognized_header",false]],
        "tree_coverage":{"entries_visited":2,"files_classified":2,"skipped_oversized":0,"skipped_sample_limit":0},
        "credential_value_kinds":"00","prefix_mask":"0000000000000003"
    }"#,
    )
    .unwrap();
    let graph = prefixes.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic)
        .unwrap()
        .with_tree_coverage(prefixes.tree_coverage());
    let mut explorer = ds_desktop::Explorer::new(session);
    let output = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    for label in ["2 entries visited · 2 files sampled", "Header samples · 2"] {
        assert!(output.shapes.iter().any(|clip| {
            matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == label)
        }));
    }

    use ds_domain::formats::{
        CredentialPattern, CredentialPatterns, CredentialValueKind, Format, FormatTreeCoverage,
        FormatTreeSkips,
    };
    let registry = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (
                Format::RegistryAuthJson,
                CredentialValueKind::Literal.into(),
            ),
            (
                Format::RegistryAuthJson,
                CredentialValueKind::Reference.into(),
            ),
            (
                Format::SystemdService,
                CredentialValueKind::Reference.into(),
            ),
            (
                Format::ComposeManifest,
                CredentialValueKind::Reference.into(),
            ),
            (Format::Dockerfile, CredentialValueKind::Reference.into()),
            (Format::Htpasswd, CredentialValueKind::Unclassified.into()),
        ],
        None,
    )
    .unwrap();
    let graph = registry.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "registry-auth-json",
        "systemd-service",
        "compose-manifest",
        "dockerfile",
        "htpasswd",
        "Samples with literal-shaped values",
        "Samples with reference-shaped values",
        "Samples with unclassified values",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let mut patterns = vec![CredentialPatterns::default(); 64];
    patterns[37].insert(CredentialPattern::HttpBearer);
    patterns[37].insert(CredentialPattern::UriUserPassword);
    let mut samples = vec![(Format::OtherText, Default::default()); 64];
    samples[0].0 = Format::DocumentLimit;
    samples[1].0 = Format::Opaque;
    samples[37] = (Format::SopsDocument, CredentialValueKind::Literal.into());
    use ds_domain::formats::sops_providers::{Provider, Providers};
    let mut recipients = vec![Providers::default(); 64];
    recipients[37].insert(Provider::Age);
    let window = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        samples,
        Some(FormatTreeCoverage {
            entries_visited: 1024,
            files_classified: 64,
            skipped_oversized: 0,
            skipped_sample_limit: 58,
        }),
    )
    .unwrap()
    .with_tree_window(896)
    .unwrap()
    .with_credential_patterns(patterns)
    .unwrap()
    .with_tree_skips(FormatTreeSkips {
        symlinks: 1,
        special: 2,
        hard_links: 3,
    })
    .unwrap()
    .with_sops_providers(recipients)
    .unwrap();
    let archived = FormatSnapshot::decode_stored(&window.encode().unwrap()).unwrap();
    let graph = archived.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic)
        .unwrap()
        .with_format_snapshot(&window);
    let mut explorer = ds_desktop::Explorer::new(session);
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "Symbolic links skipped · 1",
        "Special entries skipped · 2",
        "Files with multiple hard links skipped · 3",
        "Eligible files before this page · 896",
        "Eligible files after this page · 58",
        "Reuse the original --max-entries value.",
        "--after-sample 960",
        "document-limit",
        "Samples with HTTP Bearer authorization",
        "Samples with a user and password in a URI",
        "SOPS recipient declarations",
        "sops-age-recipient",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let position = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Samples with a user and password in a URI"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(position),
            egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let filtered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "sample.37",
        "credential-pattern-uri-user-password",
        "Clear filter",
        "Report samples · 1 observed · 62 no match · 1 unassessed",
    ] {
        assert!(
            filtered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "sample.00")));

    let position = filtered
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "sops-age-recipient"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(position),
            egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let filtered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    assert!(filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "sample.37")));
    assert!(!filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "sample.00")));

    let python_registry = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![
            (
                Format::Pypirc,
                ds_domain::formats::CredentialValueKind::Reference.into(),
            ),
            (
                Format::PipIndexConfig,
                ds_domain::formats::CredentialValueKind::Literal.into(),
            ),
        ],
        None,
    )
    .unwrap();
    let graph = python_registry.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic)
        .unwrap()
        .with_format_snapshot(&python_registry);
    let mut python = ds_desktop::Explorer::new(session);
    let _ = ctx.run(backdrop(960.), |ctx| python.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| python.show(ctx));
    for label in ["pypirc", "pip-index-config"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let later = FormatSnapshot::with_credential_values(
        "2026-03-02T00:00:00Z",
        vec![(Format::DocumentLimit, Default::default())],
        None,
    )
    .unwrap();
    let pair = ds_sdk::FormatComparisonSnapshot::from_snapshots(&window, &later, [37, 0]).unwrap();
    let changes = pair.view();
    let ctx_pair = egui::Context::default();
    let _ = ctx_pair.run(backdrop(960.), |ctx| {
        ds_desktop::show_format_comparison(ctx, &changes)
    });
    let drawn = ctx_pair.run(backdrop(960.), |ctx| {
        ds_desktop::show_format_comparison(ctx, &changes)
    });
    for label in [
        "Synthetic format comparison",
        "sample.37",
        "sample.00",
        "Credential evidence changes",
        "credential-value-literal",
        "credential-pattern-http-bearer",
        "Earlier · Observed",
        "Later · No match",
        "Later · Unassessed · Document limit",
    ] {
        assert!(
            drawn.shapes.iter().any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let older: &[u8] = br#"{"schema_version":1,"rule_version":5,"observed_at":"2026-02-28T00:00:00Z","samples":[["json_object",true]]}"#;
    let lines = [older, b"\n", &later.encode().unwrap(), b"\n"].concat();
    let mixed = ds_sdk::FormatComparisonSnapshot::from_report_lines_with_policy(
        &lines,
        [0, 0],
        ds_domain::formats::comparison::RulePolicy::AllowDifferent,
    )
    .unwrap();
    let view = mixed.view();
    let ctx_pair = egui::Context::default();
    let _ = ctx_pair.run(backdrop(960.), |ctx| {
        ds_desktop::show_format_comparison(ctx, &view)
    });
    let rendered = ctx_pair.run(backdrop(960.), |ctx| {
        ds_desktop::show_format_comparison(ctx, &view)
    });
    let rule_versions = format!(
        "Earlier rule version 5 · Later rule version {}",
        ds_domain::formats::RULE_VERSION
    );
    for label in [
        "Different detector rules · Recorded observations",
        rule_versions.as_str(),
        "Earlier observations",
        "Later observations",
        "potential-credential-field",
        "document-limit",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!rendered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Credential evidence changes")));

    let lineage = ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .graph()
        .unwrap();
    let session = ds_sdk::Session::bind(&guard, &lineage, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("occ.00000"));
    assert!(explorer.compare("2023-11-14T22:13:23Z", "2023-11-14T22:13:25Z", None));
    let diff = explorer.comparison().unwrap();
    assert_eq!(diff.gained, ["workload.9"]);
    assert_eq!(diff.lost, ["workload.7"]);
    explorer.set_view(ds_desktop::View::Timeline);
    let output = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(output.platform_output.commands.is_empty());
    assert!(output.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text.contains("workload.9"))
    }));

    let single_capture = br#"{
      "schema_version":1,
      "observed_at":"2026-03-01T00:00:00Z",
      "slots":[
        {"scope":0,"asset":0,"ordinal":1,"kind":"password","representative":0},
        {"scope":0,"asset":1,"ordinal":1,"kind":"password","representative":0}
      ]
    }"#;
    let paired_captures = br#"{
      "schema_version":2,
      "observed_at":"2026-03-03T00:00:00Z",
      "captures":{
        "earlier_observed_at":"2026-03-01T00:00:00Z",
        "later_observed_at":"2026-03-02T00:00:00Z",
        "first_later_slot":1
      },
      "slots":[
        {"scope":0,"asset":0,"ordinal":1,"kind":"password","representative":0},
        {"scope":0,"asset":1,"ordinal":1,"kind":"password","representative":0}
      ]
    }"#;
    for snapshot in [single_capture.as_slice(), paired_captures.as_slice()] {
        let reuse = ReuseSnapshot::decode(snapshot).unwrap().graph().unwrap();
        let session = ds_sdk::Session::bind(&guard, &reuse, domain, Synthetic).unwrap();
        let mut explorer = ds_desktop::Explorer::new(session);
        assert!(explorer.select("version.00"));
        explorer.set_view(ds_desktop::View::Overview);
        let output = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
        assert!(output.platform_output.commands.is_empty());
        assert!(output.shapes.iter().any(|clip| {
            matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "Relationship confidence   ·   1 recorded")
        }));
    }

    let openpgp = ds_domain::openpgp::OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-snapshot-v1.json"
    ))
    .unwrap()
    .with_bindings(vec![ds_domain::openpgp::BindingObservation {
        primary: 1,
        subkey: 2,
        signature_packet: 4,
        created_unix_seconds: 1_700_000_100,
        back_signature: false,
    }])
    .unwrap();
    let wire = openpgp.encode().unwrap();
    let openpgp = ds_domain::openpgp::OpenPgpSnapshot::decode(&wire)
        .unwrap()
        .graph()
        .unwrap();
    let session = ds_sdk::Session::bind(&guard, &openpgp, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("entry.01"));
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "entry.01")
    }));
    explorer.set_view(ds_desktop::View::Overview);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "Relationship confidence   ·   1 recorded")
    }));

    check_recorded_certificate_sources(&guard);
    check_partial_pkcs12_coverage(&guard);
    check_apache_certificate_comparison(&guard);
    check_x509_request_comparison(&guard);
    check_recorded_ssh_sources(&guard);
    check_recorded_openpgp_sources(&guard);
    check_openpgp_workload_review(&guard);
    check_ssh_workload_review(&guard);
    check_openpgp_workload_comparison(&guard);
    check_capture_lineage(&guard);

    let openpgp_pair =
        ds_sdk::OpenPgpSnapshot::decode(include_bytes!("../../../fixtures/openpgp-paired-v3.json"))
            .unwrap();
    let graph = openpgp_pair.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic).unwrap();
    let mut explorer =
        ds_desktop::Explorer::new(session).with_openpgp_comparison(openpgp_pair.comparison());
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "OpenPGP capture comparison",
        "In both · 2",
        "Later only · 1",
        "Verified bindings · 1 earlier · 0 later",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let ssh = ds_domain::ssh::SshSnapshot::decode(include_bytes!(
        "../../../fixtures/ssh-snapshot-v1.json"
    ))
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &ssh, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("entry.02"));
    explorer.set_view(ds_desktop::View::Lineage);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "entry.02")
    }));

    let paired = ds_domain::ssh::SshSnapshot::decode(include_bytes!(
        "../../../fixtures/ssh-paired-snapshot-v2.json"
    ))
    .unwrap();
    let graph = paired.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic)
        .unwrap()
        .with_ssh_comparison(paired.comparison());
    let mut explorer = ds_desktop::Explorer::new(session);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    for label in [
        "SSH capture comparison",
        "Earlier only · 1",
        "In both · 1",
        "Later only · 1",
    ] {
        assert!(rendered.shapes.iter().any(|clip| {
            matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == label)
        }));
    }

    let hosts = ds_domain::ssh::SshSnapshot::decode(include_bytes!(
        "../../../fixtures/ssh-known-hosts-paired-v4.json"
    ))
    .unwrap();
    let graph = hosts.graph().unwrap();
    let session = ds_sdk::Session::bind(&guard, &graph, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("entry.02"));
    explorer.set_view(ds_desktop::View::Lineage);
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "entry.02",
        "SyntheticTest  ssh.known-hosts.v1.revoked-marker.ed25519",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let x509 = ds_domain::x509::X509Snapshot::decode(include_bytes!(
        "../../../fixtures/x509-snapshot-v1.json"
    ))
    .unwrap()
    .with_verified_path(vec![0, 1], false)
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &x509, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("version.0"));
    explorer.set_view(ds_desktop::View::Overview);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text == "Relationship confidence   ·   1 recorded")
    }));

    let client = ds_domain::x509::X509Snapshot::decode(include_bytes!(
        "../../../fixtures/x509-client-uri-snapshot-v2.json"
    ))
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &client, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("version.0"));
    explorer.set_view(ds_desktop::View::Lineage);
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    assert!(rendered
        .shapes
        .iter()
        .any(|clip| { has_text(&clip.shape, "SyntheticTest  x509.client-uri-path.crl.v1") }));

    let combined = ds_domain::x509::X509Snapshot::decode(include_bytes!(
        "../../../fixtures/x509-verified-references-v3.json"
    ))
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &combined, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("version.1"));
    explorer.set_view(ds_desktop::View::Impact);
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in ["Confirmed or structural path", "Possible path", "02 hops"] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let reached = |name| {
        rendered
            .shapes
            .iter()
            .any(|clip| text_position(&clip.shape, name).is_some_and(|position| position.x > 260.))
    };
    assert!(reached("deployment.7"));
    assert!(!reached("deployment.8"));

    let keepass =
        KeepassSnapshot::decode(include_bytes!("../../../fixtures/keepass-snapshot-v1.json"))
            .unwrap()
            .graph()
            .unwrap();
    let session = ds_sdk::Session::bind(&guard, &keepass, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("occ.00.03"));
    explorer.set_view(ds_desktop::View::Lineage);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text.contains("version.00.03"))
    }));

    let recorded =
        KeepassSnapshot::decode(include_bytes!("../../../fixtures/keepass-snapshot-v1.json"))
            .unwrap()
            .with_recorded_source(ds_domain::keepass::RecordedKeepassSource {
                capture: ds_domain::file_objects::history::Capture {
                    sequence: 14,
                    completed_at: "2026-03-01T00:00:00Z".into(),
                    complete: true,
                    profile_registry_version: 4,
                    candidates: 3,
                },
                vault_ordinal: 2,
                key_file_ordinal: Some(0),
            })
            .unwrap()
            .graph()
            .unwrap();
    let session = ds_sdk::Session::bind(&guard, &recorded, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("source.keepass"));
    explorer.set_view(ds_desktop::View::Lineage);
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for file in ["file.vault", "file.key"] {
        assert!(
            rendered.shapes.iter().any(|clip| {
                text_position(&clip.shape, file).is_some_and(|position| position.x > 260.)
            }),
            "{file}"
        );
    }

    let source = |sequence, completed_at: &str, vault_ordinal, key_file_ordinal| {
        ds_domain::keepass::RecordedKeepassSource {
            capture: ds_domain::file_objects::history::Capture {
                sequence,
                completed_at: completed_at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 3,
            },
            vault_ordinal,
            key_file_ordinal,
        }
    };
    let comparison = ds_domain::keepass::KeepassComparison::decode(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap()
    .with_recorded_sources([
        source(14, "2026-03-01T00:00:00Z", 2, Some(0)),
        source(15, "2026-03-02T00:00:00Z", 0, Some(1)),
    ])
    .unwrap()
    .graph()
    .unwrap();
    let session = ds_sdk::Session::bind(&guard, &comparison, domain, Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    assert!(explorer.select("later.entry.01"));
    explorer.set_view(ds_desktop::View::Lineage);
    let rendered = ctx.run(egui::RawInput::default(), |ctx| explorer.show(ctx));
    assert!(rendered.shapes.iter().any(|clip| {
        matches!(&clip.shape, egui::Shape::Text(text) if text.galley.job.text.contains("earlier.entry.00"))
    }));
    for side in ["earlier", "later"] {
        assert!(explorer.select(&format!("{side}.source.keepass")));
        let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        let rendered = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        for file in ["vault", "key"] {
            let id = format!("{side}.file.{file}");
            assert!(
                rendered.shapes.iter().any(|clip| {
                    text_position(&clip.shape, &id).is_some_and(|position| position.x > 260.)
                }),
                "{id}"
            );
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_capture_lineage(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::scan_lineage::ScanLineage;
    use ds_sdk::capture_lineage::CaptureLineage;

    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let references = br#"[{"workload":7,"occurrence":0,"observed_ns":1700000002000000000,"valid_from_ns":1700000001000000000,"valid_to_ns":1700000005000000000},{"workload":9,"occurrence":0,"observed_ns":1700000003000000000,"valid_from_ns":1700000005000000000}]"#;
    let snapshot =
        CaptureLineage::from_stored_receipt(fixture.scan().clone(), 4, Some((1, references)))
            .unwrap();
    let graph = snapshot.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_capture_lineage(snapshot.source());
    assert!(explorer.select("occ.00000"));
    explorer.set_view(ds_desktop::View::Timeline);
    assert!(explorer.compare("2023-11-14T22:13:23Z", "2023-11-14T22:13:25Z", None));
    let diff = explorer.comparison().unwrap();
    assert_eq!(diff.gained, ["workload.9"]);
    assert_eq!(diff.lost, ["workload.7"]);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "Capture lineage",
        "Reference cutoff 4",
        "Reference receipt 1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_unprofiled_inventory(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        coverage::Summary,
        graph::ValidationMode::Catalog,
        snapshot::{filename_graph, DOMAIN},
    };
    let summary = Summary::decode(
        br#"{
        "mode":"metadata_summary","schema_version":2,"profile_registry_version":4,
        "visited":2,"regular_file_visits":2,"unmatched_regular_file_visits":1,
        "unique_candidates":2,"unprofiled_candidates":1,"skipped":{},
        "complete_within_requested_scope":true,"content_examined":false
    }"#,
    )
    .unwrap();
    let at = "2026-03-01T00:00:00Z";
    let graph = filename_graph(
        &summary,
        DOMAIN,
        at,
        at,
        ["dotenv", "unprofiled-file"].into_iter(),
    )
    .unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, DOMAIN, Catalog).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let visible = |output: &egui::FullOutput, label| {
        output
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, label))
    };
    assert!(visible(&output, "occ.00000") && visible(&output, "occ.00001"));
    let mut click = |screen: &egui::FullOutput, label| {
        let pos = screen
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap_or_else(|| panic!("missing {label}"));
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| explorer.show(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        ctx.run(backdrop(960.), |ctx| explorer.show(ctx))
    };
    let unprofiled = click(&output, "Unprofiled files · 1");
    assert!(visible(&unprofiled, "occ.00001") && !visible(&unprofiled, "occ.00000"));
    let dotenv = click(&unprofiled, "dotenv");
    assert!(visible(&dotenv, "occ.00000") && !visible(&dotenv, "occ.00001"));
    let cleared = click(&dotenv, "Clear profile");
    assert!(visible(&cleared, "occ.00000") && visible(&cleared, "occ.00001"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_occurrence_window() {
    let snapshot = ds_sdk::occurrence_snapshot::Snapshot::decode(include_bytes!(
        "../../../fixtures/identity-occurrence-snapshot-v1.json"
    ))
    .unwrap();
    let view = ds_desktop::IdentityOccurrence::new(snapshot);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(760.), |ctx| view.show_window(ctx));
    let rendered = ctx.run(backdrop(760.), |ctx| view.show_window(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Capture 36",
        "Occurrence 00000",
        "Identity sequence 3",
        "Partial source coverage",
        "Withdrawn",
        "Asset 7 · Version 2",
        "Supersedes event 102",
        "Effective at selected time",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_occurrence_comparison_window() {
    let comparison = ds_sdk::occurrence_comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/identity-occurrence-comparison-v1.json"
    ))
    .unwrap();
    let view = ds_desktop::IdentityOccurrence::from_comparison(comparison);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(760.), |ctx| view.show_window(ctx));
    let rendered = ctx.run(backdrop(760.), |ctx| view.show_window(ctx));
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Occurrence identity comparison",
        "Identity sequence 3",
        "Partial source coverage",
        "Assignment withdrawn",
        "Earlier decision",
        "Later decision",
        "Asset 7 · Version 2",
        "Withdrawn",
        "Effective at earlier date",
        "Effective at later date",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_asset_history_window() {
    use ds_sdk::identity_asset_history::{Item, Page, Query};
    let snapshot = ds_sdk::occurrence_snapshot::Snapshot::decode(include_bytes!(
        "../../../fixtures/identity-occurrence-snapshot-v1.json"
    ))
    .unwrap();
    let history = snapshot.history();
    let mut previous = None;
    let items = history
        .items
        .iter()
        .map(|&current| Item {
            previous: previous.replace(current),
            current,
            incomplete_source_coverage: history.incomplete_source_coverage,
        })
        .collect();
    let page = Page::from_window(
        Query {
            schema_version: 1,
            asset: 7,
            through: Some(3),
            after: 0,
        },
        history.through,
        items,
    )
    .unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_identity_asset_history(ctx, &page)
    });
    let rendered = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_identity_asset_history(ctx, &page)
    });
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Asset 7 declaration history",
        "Recorded order · Through sequence 3",
        "Capture 36 · Occurrence 00000",
        "Partial source coverage",
        "Previous declaration",
        "Asset 7 · Version 2",
        "Withdrawn",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let timeline = ds_sdk::identity_asset_timeline::Page::from_window(
        ds_sdk::identity_asset_timeline::Query {
            schema_version: 1,
            asset: 7,
            start_ns: history.items[0].declaration.effective_ns - 1,
            end_ns: history.items[2].declaration.effective_ns,
            through: Some(3),
            after: None,
        },
        3,
        page.items,
    )
    .unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_identity_asset_timeline(ctx, &timeline)
    });
    let rendered = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_identity_asset_timeline(ctx, &timeline)
    });
    assert!(rendered.platform_output.commands.is_empty());
    for expected in [
        "Asset 7 effective timeline",
        "Journal cutoff 3",
        "Effective before",
        "Effective version changed",
        "Assignment withdrawn",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_certificate_revocation() {
    use ds_domain::{
        file_objects::history::Capture,
        x509::{
            CertificateFile, CrlCheck, RecordedCertificateSources, RevocationEvidence, X509Snapshot,
        },
    };

    let at = ds_domain::graph::timestamp("2026-03-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let recorded = |list, count| {
        X509Snapshot::decode(include_bytes!("../../../fixtures/x509-snapshot-v1.json"))
            .unwrap()
            .with_references(vec![(7, 1)], vec![(3, 0)])
            .unwrap()
            .with_revocation_evidence(RevocationEvidence {
                path: vec![0, 1],
                usage: None,
                checks: vec![CrlCheck {
                    certificate: 0,
                    issuer: 1,
                    list,
                    this_update: at - 5,
                    next_update: at + 5,
                    revoked_at: Some(at - 10),
                }],
            })
            .unwrap()
            .with_recorded_sources(RecordedCertificateSources {
                bundle_page: None,
                capture: Capture {
                    sequence: 12,
                    completed_at: "2026-02-28T00:00:00Z".into(),
                    complete: false,
                    profile_registry_version: 4,
                    candidates: 3,
                },
                files: vec![
                    CertificateFile {
                        ordinal: 0,
                        certificates: vec![0, 1],
                    },
                    CertificateFile {
                        ordinal: 2,
                        certificates: vec![0],
                    },
                ],
            })
            .unwrap()
            .with_recorded_crl_lists(vec![1], vec![count])
            .unwrap()
    };
    let snapshot = recorded(0, 1);
    let snapshot = X509Snapshot::decode(&snapshot.encode().unwrap()).unwrap();
    let report = snapshot.revocation_report().unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_x509_revocation(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    assert!(output.platform_output.commands.is_empty());
    for label in [
        "Certificate revocation evidence",
        "Path refused · Revoked certificate",
        "Issuer version.1 · List 0",
        "CRL · capture.12.occ.00001",
        "capture.12.occ.00000.certificate.0",
        "capture.12.occ.00002.certificate.0",
        "deployment.3 → version.0",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "store.7 → version.1")));

    let bundle = recorded(1, 2);
    let report = bundle.revocation_report().unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_x509_revocation(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "List 2 in file")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_certificate_comparison(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        scan_lineage::{ReferenceReceipt, ScanLineage},
        x509::{
            workloads::{
                comparison::{Alignment, Comparison as WorkloadComparison, WorkloadPair},
                Review,
            },
            CertificateFile, RecordedCertificateSources, X509Snapshot,
        },
    };
    let comparison = ds_sdk::x509_comparison::Comparison::decode(include_bytes!(
        "../../../fixtures/x509-comparison-v1.json"
    ))
    .unwrap();
    let sources = |sequence, completed_at: &str, count| RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 2,
        },
        files: vec![CertificateFile {
            ordinal: 1,
            certificates: (0..count).collect(),
        }],
    };
    let sources = [
        sources(17, "2026-02-28T00:00:00Z", 3),
        sources(18, "2026-03-01T00:00:00Z", 4),
    ];
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let [earlier, later] = [0, 1].map(|side| {
        let proof = X509Snapshot::decode(&comparison.captures()[side].encode().unwrap())
            .unwrap()
            .with_verified_path(vec![side, 1 - side], false)
            .unwrap()
            .with_recorded_sources(sources[side].clone())
            .unwrap();
        let at = proof.observed_at() * 1_000_000_000;
        let workload = [7, 19][side];
        let declarations = format!(
            r#"[{{"workload":{workload},"occurrence":1,"observed_ns":{at},"valid_from_ns":{at}}}]"#
        );
        Review::new(
            proof,
            None,
            1,
            Some(ReferenceReceipt {
                sequence: 1,
                declarations: ScanLineage::from_reference_bytes(
                    fixture.scan().clone(),
                    declarations.as_bytes(),
                )
                .unwrap()
                .into_references(),
            }),
        )
        .unwrap()
    });
    let comparison = comparison.with_recorded_sources(sources).unwrap();
    let graph = comparison.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_x509_comparison(comparison.view());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for expected in [
        "Certificate capture comparison",
        "public-key.0",
        "Identical certificates · 1",
        "Capture 17 · 1 of 2 file occurrences",
        "capture.18.occ.00001.certificate.0",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let locator = "capture.18.occ.00001.certificate.0";
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, locator))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| explorer.show(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let mut expanded = backdrop(960.);
    expanded.screen_rect.as_mut().unwrap().max.y = 1000.;
    let lineage = ctx.run(expanded, |ctx| explorer.show(ctx));
    assert!(lineage
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "version.earlier.1")));
    drop(explorer);

    let compared = WorkloadComparison::new(
        comparison,
        earlier,
        later,
        Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 19,
            }],
        },
    )
    .unwrap();
    let compared = WorkloadComparison::decode(&compared.encode().unwrap()).unwrap();
    let report = compared.report().unwrap();
    let ctx = egui::Context::default();
    let show = |ctx: &egui::Context| ds_desktop::show_x509_workload_comparison(ctx, &report);
    let _ = ctx.run(backdrop(960.), show);
    let output = ctx.run(backdrop(960.), show);
    for label in [
        "Compare certificate workloads",
        "Workload 7 → 19 · Compared file evidence",
        "Identical certificate · version.1 → version.0",
        "Different certificates share a public key",
        "capture.18.occ.00001.certificate.1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_format_lineage(guard: &ds_isolation::OfflineGuard) {
    let lineage = ds_domain::formats::lineage::FormatLineage::decode(include_bytes!(
        "../../../fixtures/format-lineage-v1.json"
    ))
    .unwrap();
    let graph = lineage.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_format_lineage(lineage);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for expected in ["Synthetic format observations", "json-object", "workload.7"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    let click_at = |explorer: &mut ds_desktop::Explorer<'_>, position| {
        let mut hover = backdrop(960.);
        hover.events = vec![egui::Event::PointerMoved(position)];
        let _ = ctx.run(hover, |ctx| explorer.show(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events = vec![egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            }];
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        ctx.run(backdrop(960.), |ctx| explorer.show(ctx))
    };
    let click = |explorer: &mut ds_desktop::Explorer<'_>, output: &egui::FullOutput, name| {
        let position = output
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, name))
            .unwrap_or_else(|| panic!("missing {name}"));
        click_at(explorer, position)
    };
    let output = click(&mut explorer, &output, "json-object");
    let output = click(&mut explorer, &output, "Evidence impact");
    let output = click(&mut explorer, &output, "Evaluate");
    for expected in [
        "Matching samples · 1   Declared workloads · 1",
        "workload.7",
        "reference.7.00000",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "reference.9.00000")));
    let response = ctx
        .read_response(egui::Id::new("evidence-impact-end"))
        .unwrap();
    let _ = click_at(&mut explorer, response.interact_rect.center());
    assert!(ctx.memory(|memory| memory.has_focus(response.id)));
    let mut input = backdrop(960.);
    input.events = vec![egui::Event::Text("2026-03-03T00:00:00Z".into())];
    let output = ctx.run(input, |ctx| explorer.show(ctx));
    let output = click(&mut explorer, &output, "Evaluate");
    for expected in [
        "Matching samples · 1   Workloads in period · 2",
        "Ended in period",
        "Began in period",
        "Active references · 1 → 0",
        "Active references · 0 → 1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }

    use ds_domain::formats::{
        lineage::{
            environment_files::{
                EnvironmentFileBinding, EnvironmentFileCoverage, EnvironmentFileRequirement,
                EnvironmentFiles,
            },
            SystemdServiceCoverage,
        },
        CredentialValueKind, Format, FormatSnapshot,
    };
    let format = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (
                Format::SystemdService,
                CredentialValueKind::Reference.into(),
            ),
            (
                Format::SystemdEnvironmentFile,
                CredentialValueKind::Literal.into(),
            ),
        ],
        None,
    )
    .unwrap();
    let lineage = ds_sdk::FormatLineage::from_systemd_environment_capture(
        format,
        vec![SystemdServiceCoverage {
            unmatched_absolute: 1,
            deferred: 2,
        }],
        vec![(1, 1)],
        None,
        EnvironmentFiles {
            services: vec![EnvironmentFileCoverage::default()],
            bindings: vec![EnvironmentFileBinding {
                workload: 1,
                occurrence: 1,
                requirement: EnvironmentFileRequirement::Required,
                environment_only: true,
            }],
        },
    )
    .unwrap();
    let graph = lineage.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut systemd = ds_desktop::Explorer::new(session).with_format_lineage(lineage);
    let output = ctx.run(backdrop(960.), |ctx| systemd.show(ctx));
    let output = click(&mut systemd, &output, "systemd-environment-file");
    let output = click(&mut systemd, &output, "Evidence impact");
    let output = click(&mut systemd, &output, "Evaluate");
    for label in [
        "Service fragments 1 · Matched references 1 · Unselected paths 1 · Deferred declarations 2",
        "reference.1.00001",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_domain::formats::lineage::compose_builds::ComposeBuild;
    use ds_domain::formats::lineage::compose_mounts::{
        ComposeMountBinding, ComposeMountCoverage, ComposeMounts,
    };
    use ds_domain::formats::lineage::compose_secrets::{
        ComposeSecretBinding, ComposeSecretUse, ComposeSecrets, ComposeServiceCoverage,
    };
    let compose = ds_sdk::FormatLineage::from_compose_with_builds(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::ComposeManifest,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::Dockerfile, CredentialValueKind::Reference.into()),
            ],
            None,
        )
        .unwrap(),
        ComposeSecrets {
            services: vec![ComposeServiceCoverage::default()],
            bindings: vec![ComposeSecretBinding {
                workload: 1,
                occurrence: 1,
                usage: ComposeSecretUse::ServiceAndBuild,
            }],
        },
        vec![ComposeBuild::Selected { occurrence: 1 }],
    )
    .unwrap()
    .with_compose_mounts(ComposeMounts {
        services: vec![ComposeMountCoverage {
            assessed: true,
            ..Default::default()
        }],
        bindings: vec![ComposeMountBinding {
            workload: 1,
            occurrence: 1,
            mounts: 1,
        }],
    })
    .unwrap();
    let graph = compose.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut compose = ds_desktop::Explorer::new(session).with_format_lineage(compose);
    let output = ctx.run(backdrop(960.), |ctx| compose.show(ctx));
    let output = click(&mut compose, &output, "dockerfile");
    let output = click(&mut compose, &output, "Evidence impact");
    let output = click(&mut compose, &output, "Evaluate");
    for label in [
        "Compose services 1 · Matched references 1 · Missing definitions 0 · Unselected files 0 · Deferred declarations 0",
        "Build files selected 1 · Unselected 0 · Deferred 0",
        "Recipes assessed 1/1 · Secret mounts matched 1 · Undeclared 0 · Source unavailable 0 · Deferred 0",
        "reference.1.00001",
    ] {
        assert!(output.shapes.iter().any(|clip| has_text(&clip.shape, label)), "{label}");
    }

    use ds_sdk::npm_registry::{FileReference, NpmRegistryFiles, RegistryFiles};
    let lineage = ds_sdk::FormatLineage::from_npm_registry_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::NpmRegistryAuth,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::PrivateKeyArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        NpmRegistryFiles {
            registries: vec![RegistryFiles {
                certfile: Some(FileReference::Unselected {}),
                keyfile: Some(FileReference::Selected { occurrence: 1 }),
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![5, 7],
    })
    .unwrap();
    let archived = lineage.encode().unwrap();
    let graph = lineage.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut npm = ds_desktop::Explorer::new(session).with_format_lineage(lineage);
    ctx.style_mut(|style| style.animation_time = 0.);
    let output = ctx.run(backdrop(960.), |ctx| npm.show(ctx));
    let output = click(&mut npm, &output, "Evidence impact");
    let output = click(&mut npm, &output, "Registry settings");
    for label in [
        "npm registry file references · Selected links 1",
        "Source capture 14 · Configuration occ.00005",
        "Registry 1",
        "certfile · Outside selection",
        "keyfile · sample.01 · occ.00007",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let lineage = click(&mut npm, &output, "keyfile · sample.01 · occ.00007");
    for label in ["sample.01", "01 hops", "Possible path"] {
        assert!(
            lineage
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_sdk::kubeconfig_files::{
        ClusterFiles, ContextFiles, EntryReference, FileSetting, KubeconfigFiles, UserFiles,
    };
    let kubeconfig = ds_sdk::FormatLineage::from_kubeconfig_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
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
            users: vec![UserFiles {
                key: Some(FileSetting::Inline {}),
                ..Default::default()
            }],
            contexts: vec![ContextFiles {
                cluster: EntryReference::Linked { entry: 0 },
                user: EntryReference::Linked { entry: 0 },
            }],
        },
    )
    .unwrap();
    let kubeconfig = kubeconfig
        .with_recorded_sources(ds_sdk::RecordedFormatSources {
            capture: ds_domain::file_objects::history::Capture {
                sequence: 14,
                completed_at: "2026-02-28T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 8,
            },
            ordinals: vec![5, 7],
        })
        .unwrap();
    let recorded_kubeconfig = kubeconfig.encode().unwrap();
    let graph = kubeconfig.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut kubeconfig = ds_desktop::Explorer::new(session).with_format_lineage(kubeconfig);
    let output = ctx.run(backdrop(960.), |ctx| kubeconfig.show(ctx));
    let output = click(&mut kubeconfig, &output, "Evidence impact");
    let output = click(&mut kubeconfig, &output, "Context file references");
    for label in [
        "Kubeconfig contexts 1 · Selected links 1",
        "Context 1",
        "Cluster · Entry 1",
        "User · Entry 1",
        "client-key · Inline data",
        "certificate-authority · sample.01 · occ.00007",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(
        &mut kubeconfig,
        &output,
        "certificate-authority · sample.01 · occ.00007",
    );
    for label in ["sample.01", "01 hops", "Possible path"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_sdk::npm_workloads::{Review, ReviewRequest};
    let observed = ds_domain::graph::timestamp("2026-03-01T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let scan = ds_domain::snapshot::Snapshot::decode(
        br#"{
        "schema_version":1,
        "summary":{"schema_version":2,"mode":"metadata_summary","profile_registry_version":4,
            "visited":8,"regular_file_visits":8,"unmatched_regular_file_visits":8,
            "unique_candidates":8,"unprofiled_candidates":8,"skipped":{},
            "complete_within_requested_scope":true,"content_examined":false},
        "started_ns":1772236800000000000,"completed_ns":1772236800000000000,
        "profiles":["unprofiled-file","unprofiled-file","unprofiled-file","unprofiled-file",
            "unprofiled-file","unprofiled-file","unprofiled-file","unprofiled-file"]
    }"#,
    )
    .unwrap();
    let declarations = format!(
        r#"[{{"workload":17,"occurrence":7,"observed_ns":{observed},"valid_from_ns":{observed}}}]"#
    );
    let declarations = ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
        scan.clone(),
        declarations.as_bytes(),
    )
    .unwrap()
    .into_references();
    let kubeconfig_review = ds_sdk::kubeconfig_workloads::Review::new(
        ds_sdk::FormatLineage::decode(&recorded_kubeconfig).unwrap(),
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = kubeconfig_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut kubeconfig = ds_desktop::Explorer::new(session)
        .with_kubeconfig_workload_review(kubeconfig_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| kubeconfig.show(ctx));
    for label in [
        "Synthetic kubeconfig review",
        "Kubeconfig workload references",
        "occ.00007 · sample.01",
        "Context 1 · certificate-authority",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut kubeconfig, &output, "Declared workload 17");
    for label in ["workload.consumer.17", "sample.01", "Possible path"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_sdk::maven_files::{MavenServerFiles, ServerKey};
    let maven = ds_sdk::FormatLineage::from_maven_server_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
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
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![5, 7],
    })
    .unwrap();
    let encoded = maven.encode().unwrap();
    let graph = maven.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut maven = ds_desktop::Explorer::new(session).with_format_lineage(maven);
    let output = ctx.run(backdrop(960.), |ctx| maven.show(ctx));
    let output = click(&mut maven, &output, "Evidence impact");
    let output = click(&mut maven, &output, "Server key files");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Maven servers 2 · Selected links 1")));
    let output = click(
        &mut maven,
        &output,
        "Server 2 · private-key · sample.01 · occ.00007",
    );
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    let maven_review = ds_sdk::maven_workloads::Review::new(
        ds_sdk::FormatLineage::decode(&encoded).unwrap(),
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = maven_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut maven = ds_desktop::Explorer::new(session)
        .with_maven_workload_review(maven_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| maven.show(ctx));
    for label in [
        "Maven workload references",
        "Server 2 · private-key",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut maven, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.17")));

    use ds_sdk::pip_tls_files::{PipSection, PipTlsFiles, PipTlsSettings};
    let pip = ds_sdk::FormatLineage::from_pip_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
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
                client_cert: Some(FileReference::Deferred {}),
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![5, 7],
    })
    .unwrap();
    let encoded = pip.encode().unwrap();
    let pip = ds_sdk::FormatLineage::decode(&encoded).unwrap();
    let graph = pip.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut pip = ds_desktop::Explorer::new(session).with_format_lineage(pip);
    let output = ctx.run(backdrop(960.), |ctx| pip.show(ctx));
    let output = click(&mut pip, &output, "Evidence impact");
    let output = click(&mut pip, &output, "pip TLS files");
    for label in ["install", "client-cert · Deferred"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut pip, &output, "cert · sample.01 · occ.00007");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    let java = ds_sdk::FormatLineage::from_java_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (Format::JavaTlsArguments, Default::default()),
                (Format::JksKeystore, Default::default()),
            ],
            None,
        )
        .unwrap(),
        ds_sdk::java_tls_files::JavaTlsFiles {
            key_store: Some(FileReference::Deferred {}),
            trust_store: Some(FileReference::Selected { occurrence: 1 }),
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 15,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![6, 3],
    })
    .unwrap();
    let graph = java.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut java = ds_desktop::Explorer::new(session).with_format_lineage(java);
    let output = ctx.run(backdrop(960.), |ctx| java.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Key store · Deferred")));
    let output = click(&mut java, &output, "Trust store · sample.01 · occ.00003");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_sdk::git_credential_files::{
        Declaration as GitHelper, GitCredentialFiles, Helper, Scope as GitScope,
    };
    let git = ds_sdk::FormatLineage::from_git_credential_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::GitCredentialConfig,
                    ds_domain::formats::CredentialValueKind::Reference.into(),
                ),
                (
                    Format::HttpCredentialUrlList,
                    ds_domain::formats::CredentialValueKind::Literal.into(),
                ),
            ],
            None,
        )
        .unwrap(),
        GitCredentialFiles {
            includes_declared: true,
            declarations: vec![
                GitHelper {
                    scope: GitScope::Unscoped,
                    helper: Helper::Reset {},
                },
                GitHelper {
                    scope: GitScope::UrlScoped,
                    helper: Helper::Store {
                        file: FileReference::Selected { occurrence: 1 },
                    },
                },
            ],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 16,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![6, 3],
    })
    .unwrap();
    let graph = git.graph().unwrap();
    let declared_ns = ds_domain::graph::timestamp("2026-02-28T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let git_review = ds_sdk::git_credential_workloads::Review::new(
        ds_sdk::FormatLineage::decode_stored(&git.encode().unwrap()).unwrap(),
        &ds_sdk::git_credential_workloads::ReviewRequest::new(None, None, Some(1)).unwrap(),
        1,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 1,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan.clone(),
                format!(
                    r#"[{{"occurrence":6,"workload":17,"observed_ns":{declared_ns},"valid_from_ns":{declared_ns}}}]"#
                )
                .as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut git = ds_desktop::Explorer::new(session).with_format_lineage(git);
    let output = ctx.run(backdrop(960.), |ctx| git.show(ctx));
    for label in [
        "Git credential helpers",
        "Include paths declared · Outside coverage",
        "Helper 1 · Unscoped · Reset",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(
        &mut git,
        &output,
        "Helper 2 · URL scope · Store file · sample.01 · occ.00003",
    );
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_domain::formats::lineage::ansible_vault_files::{
        AnsibleVaultFiles, Declaration as VaultDeclaration, Origin,
    };
    let vaults = ds_sdk::FormatLineage::from_ansible_vault_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::AnsibleVaultConfig,
                    ds_domain::formats::CredentialValueKind::Reference.into(),
                ),
                (Format::OtherText, Default::default()),
                (Format::AnsibleVaultEnvelope, Default::default()),
                (Format::AnsibleVaultYaml, Default::default()),
            ],
            None,
        )
        .unwrap(),
        AnsibleVaultFiles {
            declarations: vec![VaultDeclaration {
                origin: Origin::VaultIdentity,
                source: FileReference::Selected { occurrence: 1 },
                vaults: vec![2, 3],
            }],
        },
    )
    .unwrap();
    let graph = vaults.graph().unwrap();
    let vaults_review = ds_sdk::ansible_vault_workloads::Review::new(
        ds_sdk::FormatLineage::decode_stored(&vaults.encode().unwrap())
            .unwrap()
            .with_recorded_sources(ds_sdk::RecordedFormatSources {
                capture: ds_domain::file_objects::history::Capture {
                    sequence: 16,
                    completed_at: "2026-02-28T00:00:00Z".into(),
                    complete: true,
                    profile_registry_version: 4,
                    candidates: 8,
                },
                ordinals: vec![6, 3, 4, 7],
            })
            .unwrap(),
        &ds_sdk::ansible_vault_workloads::ReviewRequest::new(None, None, Some(1)).unwrap(),
        1,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 1,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan.clone(),
                format!(
                    r#"[{{"occurrence":4,"workload":18,"observed_ns":{declared_ns},"valid_from_ns":{declared_ns}}},{{"occurrence":7,"workload":19,"observed_ns":{declared_ns},"valid_from_ns":{declared_ns}}}]"#
                )
                .as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut vaults = ds_desktop::Explorer::new(session).with_format_lineage(vaults);
    let output = ctx.run(backdrop(960.), |ctx| vaults.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Ansible Vault declarations")));
    let output = click(&mut vaults, &output, "Matching vault label · sample.02");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    let graph = vaults_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut vaults = ds_desktop::Explorer::new(session)
        .with_ansible_vault_workload_review(vaults_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| vaults.show(ctx));
    for label in [
        "Ansible Vault workload references",
        "Declaration 1 · Vault envelope",
        "Declaration 1 · Vault values in YAML",
        "Declared workload 18",
        "Declared workload 19",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_domain::formats::lineage::ssh_config_files::{
        FileDeclaration, FileRole as SshRole, Scope as SshScope, ScopeKind, SshConfigFiles,
    };
    let ssh = ds_sdk::FormatLineage::from_ssh_config_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::SshClientConfig,
                    ds_domain::formats::CredentialValueKind::Reference.into(),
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
                    role: SshRole::Identity,
                    file: FileReference::Selected { occurrence: 1 },
                }],
                deferred_includes: 0,
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 17,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![6, 4],
    })
    .unwrap();
    let review = ds_sdk::ssh_config_workloads::Review::new(
        ssh,
        &ds_sdk::ssh_config_workloads::ReviewRequest::new(None, None, Some(1)).unwrap(),
        1,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 1,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan.clone(),
                format!(
                    r#"[{{"occurrence":6,"workload":18,"observed_ns":{declared_ns},"valid_from_ns":{declared_ns}}}]"#
                )
                .as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    ).unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut ssh = ds_desktop::Explorer::new(session)
        .with_ssh_config_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| ssh.show(ctx));
    for label in [
        "OpenSSH configuration workload references",
        "openssh-encrypted-private-key",
        "Block 1 · IdentityFile",
        "Declared workload 18",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let graph = git_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut git = ds_desktop::Explorer::new(session)
        .with_git_credential_workload_review(git_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| git.show(ctx));
    for label in [
        "Git credential workload references",
        "Store helper 2 · URL scope",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut git, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.17")));

    let gradle = ds_sdk::FormatLineage::from_gradle_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::GradleProperties,
                    ds_domain::formats::CredentialValueKind::Reference.into(),
                ),
                (Format::JksKeystore, Default::default()),
            ],
            None,
        )
        .unwrap(),
        ds_sdk::gradle_files::GradleFiles {
            system_key_store: Some(FileReference::Selected { occurrence: 1 }),
            jvm_trust_store: Some(FileReference::Deferred {}),
            ..Default::default()
        },
    )
    .unwrap();
    let graph = gradle.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut gradle = ds_desktop::Explorer::new(session).with_format_lineage(gradle);
    let output = ctx.run(backdrop(960.), |ctx| gradle.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "JVM argument trust store · Deferred")));
    let output = click(
        &mut gradle,
        &output,
        "System property key store · sample.01",
    );
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_domain::formats::lineage::apache_auth_files::{ApacheAuthFiles, Declaration, Scope};
    let apache = ds_sdk::FormatLineage::from_apache_auth_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::ApacheAuthConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::Htpasswd, CredentialValueKind::Unclassified.into()),
            ],
            None,
        )
        .unwrap(),
        ApacheAuthFiles {
            declarations: vec![
                Declaration {
                    scope: Scope::Directory,
                    file: FileReference::Selected { occurrence: 1 },
                },
                Declaration {
                    scope: Scope::Conditional,
                    file: FileReference::Deferred {},
                },
            ],
        },
    )
    .unwrap();
    let graph = apache.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut apache = ds_desktop::Explorer::new(session).with_format_lineage(apache);
    let output = ctx.run(backdrop(960.), |ctx| apache.show(ctx));
    for label in [
        "Apache AuthUserFile declarations",
        "Directory · sample.01",
        "Conditional · Deferred",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut apache, &output, "Directory · sample.01");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_domain::formats::lineage::apache_tls_files::{
        ApacheTlsFiles, Declaration as TlsDeclaration, Role,
    };
    let apache_tls = ds_sdk::FormatLineage::from_apache_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::ApacheTlsConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::CertificateDer, Default::default()),
            ],
            None,
        )
        .unwrap(),
        ApacheTlsFiles {
            has_includes: true,
            declarations: vec![
                TlsDeclaration {
                    scope: Scope::VirtualHost,
                    role: Role::Certificate,
                    file: FileReference::Selected { occurrence: 1 },
                },
                TlsDeclaration {
                    scope: Scope::Conditional,
                    role: Role::PrivateKey,
                    file: FileReference::Deferred {},
                },
            ],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 17,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        ordinals: vec![2, 1],
    })
    .unwrap();
    let graph = apache_tls.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut apache_tls = ds_desktop::Explorer::new(session).with_format_lineage(apache_tls);
    let output = ctx.run(backdrop(960.), |ctx| apache_tls.show(ctx));
    for label in [
        "Apache TLS files",
        "Include directives outside this view",
        "Server certificate · Virtual host · sample.01 · occ.00001",
        "Server private key · Conditional · Deferred",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(
        &mut apache_tls,
        &output,
        "Server certificate · Virtual host · sample.01 · occ.00001",
    );
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_sdk::nginx_tls_files::{
        Declaration as NginxDeclaration, NginxTlsFiles, Role as NginxRole, Scope as NginxScope,
    };
    let file = ds_sdk::FormatLineage::from_nginx_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::NginxTlsConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::OtherText, Default::default()),
            ],
            None,
        )
        .unwrap(),
        NginxTlsFiles {
            has_includes: true,
            declarations: vec![
                NginxDeclaration {
                    scope: NginxScope::Server,
                    block: Some(2),
                    role: NginxRole::KeyPassphraseFile,
                    file: FileReference::Selected { occurrence: 1 },
                },
                NginxDeclaration {
                    scope: NginxScope::Server,
                    block: Some(3),
                    role: NginxRole::PrivateKey,
                    file: FileReference::Deferred {},
                },
                NginxDeclaration {
                    scope: NginxScope::Location,
                    block: Some(4),
                    role: NginxRole::ProxyCertificate,
                    file: FileReference::Selected { occurrence: 1 },
                },
                NginxDeclaration {
                    scope: NginxScope::Server,
                    block: Some(2),
                    role: NginxRole::SessionTicketKey,
                    file: FileReference::Selected { occurrence: 1 },
                },
            ],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 19,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 5,
        },
        ordinals: vec![3, 4],
    })
    .unwrap();
    let graph = file.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut nginx = ds_desktop::Explorer::new(session).with_format_lineage(file);
    let output = ctx.run(backdrop(960.), |ctx| nginx.show(ctx));
    let selected = "Key passphrase file · Server block 2 · sample.01 · occ.00004";
    for label in [
        "NGINX TLS files",
        selected,
        "Server private key · Server block 3 · Deferred",
        "Proxy client certificate · Location block 4 · sample.01 · occ.00004",
        "Session ticket key file · Server block 2 · sample.01 · occ.00004",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut nginx, &output, selected);
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_domain::formats::lineage::cargo_registry::{CargoRegistrySources, CredentialFile};
    let cargo = ds_sdk::FormatLineage::from_cargo_registry(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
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
            ambiguous: 2,
            files: vec![CredentialFile {
                position: 1,
                empty_tokens: 0,
                literal_tokens: 1,
            }],
        },
    )
    .unwrap();
    let cargo_bytes = cargo.encode().unwrap();
    let cargo_for_review = ds_sdk::FormatLineage::decode(&cargo_bytes)
        .unwrap()
        .with_recorded_sources(ds_sdk::RecordedFormatSources {
            capture: ds_domain::file_objects::history::Capture {
                sequence: 17,
                completed_at: "2023-11-14T22:13:21Z".into(),
                complete: true,
                profile_registry_version: 2,
                candidates: 2,
            },
            ordinals: vec![1, 0],
        })
        .unwrap();
    let graph = cargo.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut cargo = ds_desktop::Explorer::new(session).with_format_lineage(cargo);
    let output = ctx.run(backdrop(960.), |ctx| cargo.show(ctx));
    for label in ["Cargo registry declarations", "1 unmatched · 2 ambiguous"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut cargo, &output, "0 empty · 1 literal · sample.01");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_domain::formats::lineage::google_external_account::{
        GoogleExternalAccountFiles, TokenFormat,
    };
    let google = ds_sdk::FormatLineage::from_google_external_account(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::GoogleExternalAccountJson,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::JsonObject, Default::default()),
            ],
            None,
        )
        .unwrap(),
        GoogleExternalAccountFiles {
            token_format: TokenFormat::Json,
            token_file: FileReference::Selected { occurrence: 1 },
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 17,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 9,
        },
        ordinals: vec![5, 8],
    })
    .unwrap();
    let google_for_review = ds_sdk::FormatLineage::decode(&google.encode().unwrap()).unwrap();
    let graph = google.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut google = ds_desktop::Explorer::new(session).with_format_lineage(google);
    let output = ctx.run(backdrop(960.), |ctx| google.show(ctx));
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Google external account")));
    let output = click(
        &mut google,
        &output,
        "Subject token JSON file · sample.01 · occ.00008",
    );
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_sdk::google_external_account_workloads::{
        Review as GoogleReview, ReviewRequest as GoogleRequest,
    };
    let request = GoogleRequest::new(None, None, Some(0)).unwrap();
    let review = GoogleReview::new(google_for_review, &request, 0, None).unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut google_review = ds_desktop::Explorer::new(session)
        .with_google_external_account_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| google_review.show(ctx));
    for label in [
        "Google external account workload references",
        "Subject token JSON file",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut google_review, &output, "occ.00008 · sample.01");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_sdk::cargo_registry_workloads::{Review as CargoReview, ReviewRequest as CargoRequest};
    let request = CargoRequest::new(None, None, Some(5)).unwrap();
    let review = CargoReview::new(
        cargo_for_review,
        &request,
        5,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 5,
            declarations: ds_domain::scan_lineage::ScanLineage::decode(include_bytes!(
                "../../../fixtures/scan-lineage-v1.json"
            ))
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut cargo_review = ds_desktop::Explorer::new(session)
        .with_cargo_registry_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| cargo_review.show(ctx));
    for label in [
        "Cargo registry workload references",
        "Declaration receipt 5",
        "occ.00001 · sample.00",
        "occ.00000 · sample.01",
        "Registry credential file",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut cargo_review, &output, "Declared workload 9");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.9")));

    use ds_sdk::cargo_registry_workloads::comparison as cargo_comparison;
    let later_cargo = ds_sdk::FormatLineage::decode(&cargo_bytes)
        .unwrap()
        .with_recorded_sources(ds_sdk::RecordedFormatSources {
            capture: ds_domain::file_objects::history::Capture {
                sequence: 18,
                completed_at: "2026-02-28T00:00:00Z".into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 2,
            },
            ordinals: vec![0, 1],
        })
        .unwrap();
    let later = CargoReview::new(
        later_cargo,
        &CargoRequest::new(None, None, Some(6)).unwrap(),
        6,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 6,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan.clone(),
                br#"[{"occurrence":1,"workload":10,"observed_ns":1772323200000000000,"valid_from_ns":1772323200000000000}]"#,
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let pair = cargo_comparison::Comparison::new(
        review,
        later,
        cargo_comparison::Alignment {
            workloads: vec![cargo_comparison::WorkloadPair {
                earlier: 9,
                later: 10,
            }],
        },
    )
    .unwrap();
    let graph = pair.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut cargo_pair = ds_desktop::Explorer::new(session)
        .with_cargo_registry_workload_comparison(pair.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| cargo_pair.show(ctx));
    for label in [
        "Compare Cargo registry workloads",
        "Reference receipt 5 · cutoff 5",
        "Reference receipt 6 · cutoff 6",
        "Credential declarations · Active in both",
        "occ.00000 · Active declaration",
        "occ.00001 · Active declaration",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut cargo_pair, &output, "Workload 10");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "later.workload.consumer.10")));

    use ds_sdk::aws_profiles::{AwsProfiles, ProfileSection, SourceProfile};
    use ds_sdk::gnupg_files::{Declaration as GnuPgDeclaration, FileRole, GnuPgFiles};
    let gnupg_configuration = |observed: &str, format, capture, ordinals| {
        ds_sdk::FormatLineage::from_gnupg_files(
            FormatSnapshot::with_credential_values(
                observed,
                vec![
                    (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                    (format, Default::default()),
                ],
                None,
            )
            .unwrap(),
            GnuPgFiles {
                no_keyring: false,
                no_default_keyring: true,
                declarations: vec![
                    GnuPgDeclaration {
                        role: FileRole::Keyring,
                        file: FileReference::Selected { occurrence: 1 },
                    },
                    GnuPgDeclaration {
                        role: FileRole::TrustDatabase,
                        file: FileReference::Deferred {},
                    },
                ],
            },
        )
        .unwrap()
        .with_recorded_sources(ds_sdk::RecordedFormatSources { capture, ordinals })
        .unwrap()
    };
    let gpg = gnupg_configuration(
        "2026-03-01T00:00:00Z",
        Format::GnuPgKeyboxHeader,
        ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        vec![5, 7],
    );
    let graph = gpg.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let packets = ds_sdk::OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-snapshot-v1.json"
    ))
    .unwrap();
    let keyring_inventory = ds_sdk::OpenPgpSnapshot::from_recorded_files(
        gpg.recorded_sources().unwrap().capture.clone(),
        "2026-03-01T00:00:00Z",
        [(7, packets, vec![0, 1])],
    )
    .unwrap();
    let keyring_review = ds_sdk::gnupg_keyrings::Review::new(
        ds_sdk::FormatLineage::decode(&gpg.encode().unwrap()).unwrap(),
        keyring_inventory,
    )
    .unwrap();
    let mut gpg = ds_desktop::Explorer::new(session).with_format_lineage(gpg);
    let _ = ctx.run(backdrop(960.), |ctx| gpg.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| gpg.show(ctx));
    for label in [
        "GnuPG files",
        "Default keyring excluded",
        "Trust database · Deferred",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut gpg, &output, "Public keyring · sample.01 · occ.00007");
    for label in [
        "sample.01",
        "sample.00",
        "Missing links cannot establish safety.",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let graph = keyring_review.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut keyrings =
        ds_desktop::Explorer::new(session).with_gnupg_keyrings(keyring_review.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| keyrings.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| keyrings.show(ctx));
    for label in ["GnuPG keyrings", "occ.00007", "Public keyring", "entry.00"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut keyrings, &output, "entry.00");
    for label in [
        "entry.00",
        "sample.01",
        "Missing links cannot establish safety.",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let packets = ds_sdk::OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-recorded-pair-v5.json"
    ))
    .unwrap();
    let pair = packets.recorded_pair_inventory().unwrap();
    let comparison = ds_sdk::gnupg_keyrings::comparison::Comparison::new(
        gnupg_configuration(
            &pair.earlier.observed_at,
            Format::GnuPgKeyboxHeader,
            pair.earlier.capture,
            vec![1, 0],
        ),
        gnupg_configuration(
            &pair.later.observed_at,
            Format::OpenPgpPublicKeyHeader,
            pair.later.capture,
            vec![1, 0],
        ),
        packets,
    )
    .unwrap();
    let graph = comparison.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut keyrings = ds_desktop::Explorer::new(session)
        .with_gnupg_keyring_comparison(comparison.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| keyrings.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| keyrings.show(ctx));
    for label in [
        "GnuPG keyring comparison",
        "Observed in both",
        "earlier.sample.01",
        "later.sample.01",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut keyrings, &output, "later.sample.01");
    for label in ["later.sample.00", "entry.02"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_sdk::gnupg_keyrings::ownertrust;
    let packets = ds_sdk::OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-snapshot-v1.json"
    ))
    .unwrap();
    let trust = ownertrust::Review::new(
        packets,
        vec![ownertrust::Assignment {
            record: 1,
            key: 0,
            level: ownertrust::Level::Marginal,
            disabled: true,
        }],
        ownertrust::Coverage {
            unmatched_records: 1,
            ..Default::default()
        },
    )
    .unwrap()
    .with_recorded_sources(ownertrust::RecordedSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 7,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 2,
        },
        keyring_ordinal: 1,
        export_ordinal: 0,
    })
    .unwrap();
    let graph = trust.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut trust =
        ds_desktop::Explorer::new(session).with_gnupg_ownertrust(trust.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| trust.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| trust.show(ctx));
    for label in [
        "ownertrust.001",
        "marginal",
        "Disable flag recorded",
        "Unmatched records · 1",
        "Capture 7 · 2026-02-28T00:00:00Z",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut trust, &output, "occ.7.00000");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "ownertrust.001")));
    let output = click(&mut trust, &output, "ownertrust.001");
    for label in ["ownertrust.001", "entry.00"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let ownertrust_review = |observed, level, disabled| {
        let inventory = include_str!("../../../fixtures/openpgp-snapshot-v1.json")
            .replace("2026-03-01T00:00:00Z", observed);
        ownertrust::Review::new(
            ds_sdk::OpenPgpSnapshot::decode(inventory.as_bytes()).unwrap(),
            vec![ownertrust::Assignment {
                record: 0,
                key: 0,
                level,
                disabled,
            }],
            ownertrust::Coverage::default(),
        )
        .unwrap()
    };
    let comparison = ownertrust::comparison::Comparison::new(
        ownertrust_review("2026-03-01T00:00:00Z", ownertrust::Level::Ultimate, true),
        ownertrust_review("2026-03-02T00:00:00Z", ownertrust::Level::Full, false),
        "2026-03-03T00:00:00Z",
        vec![[0, 0]],
    )
    .unwrap();
    let graph = comparison.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut trust = ds_desktop::Explorer::new(session)
        .with_gnupg_ownertrust_comparison(comparison.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| trust.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| trust.show(ctx));
    for label in [
        "Declaration changed",
        "Earlier · ultimate · disabled",
        "Later · full",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut trust, &output, "Later · full");
    for label in ["later.ownertrust.000", "entry.03"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let aws = ds_sdk::FormatLineage::from_aws_profiles(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![(
                Format::AwsSharedProfile,
                CredentialValueKind::Reference.into(),
            )],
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
                    file: 0,
                    source: Some(SourceProfile::Selected { profile: 0 }),
                },
                ProfileSection {
                    file: 0,
                    source: Some(SourceProfile::Ambiguous {}),
                },
            ],
        },
    )
    .unwrap();
    let graph = aws.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut aws = ds_desktop::Explorer::new(session).with_format_lineage(aws);
    let output = ctx.run(backdrop(960.), |ctx| aws.show(ctx));
    for label in ["AWS source profiles", "Cycle", "Ambiguous source profile"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut aws, &output, "aws.profile.000");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    use ds_sdk::aws_profiles::comparison::{
        Alignment as AwsAlignment, Comparison as AwsComparison, PositionPair,
    };
    let make = |at, source| {
        ds_sdk::FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                at,
                vec![(
                    Format::AwsSharedProfile,
                    CredentialValueKind::Reference.into(),
                )],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![
                    ProfileSection { file: 0, source },
                    ProfileSection {
                        file: 0,
                        source: None,
                    },
                ],
            },
        )
        .unwrap()
    };
    let aws = AwsComparison::new(
        make("2026-03-01T00:00:00Z", None),
        make(
            "2026-03-02T00:00:00Z",
            Some(SourceProfile::Selected { profile: 1 }),
        ),
        AwsAlignment {
            profiles: vec![PositionPair {
                earlier: 0,
                later: 0,
            }],
        },
    )
    .unwrap();
    let graph = aws.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut aws =
        ds_desktop::Explorer::new(session).with_aws_profile_comparison(aws.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| aws.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| aws.show(ctx));
    for label in ["Declaration added", "aws.profile.000", "Unpaired profiles"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let later_position = output
        .shapes
        .iter()
        .filter_map(|clip| {
            text_position(&clip.shape, "aws.profile.000")
                .filter(|position| clip.clip_rect.contains(*position))
        })
        .nth(1)
        .unwrap();
    let output = click_at(&mut aws, later_position);
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Possible path")));

    let recorded_aws = make(
        "2026-03-01T00:00:00Z",
        Some(SourceProfile::Selected { profile: 1 }),
    )
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![7],
    })
    .unwrap();
    let review = ds_sdk::aws_profile_workloads::Review::new(
        recorded_aws,
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut aws = ds_desktop::Explorer::new(session)
        .with_aws_profile_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| aws.show(ctx));
    for label in [
        "AWS profile workload references",
        "occ.00007 · sample.00",
        "aws.profile.001",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut aws, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.17")));

    let gradle = ds_sdk::FormatLineage::from_gradle_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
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
        ds_sdk::gradle_files::GradleFiles {
            system_key_store: Some(FileReference::Selected { occurrence: 1 }),
            jvm_key_store: Some(FileReference::Selected { occurrence: 1 }),
            ..Default::default()
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![6, 7],
    })
    .unwrap();
    let review = ds_sdk::gradle_workloads::Review::new(
        gradle,
        &ReviewRequest::new(None, None, Some(3)).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut gradle =
        ds_desktop::Explorer::new(session).with_gradle_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| gradle.show(ctx));
    for label in [
        "Gradle workload references",
        "occ.00007 · sample.01",
        "system property key store",
        "jvm key store",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut gradle, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.17")));

    use ds_sdk::gradle_workloads::comparison as gradle_comparison;
    let later_at = "2026-03-02T00:00:00Z";
    let later_ns = ds_domain::graph::timestamp(later_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let later_gradle = ds_sdk::FormatLineage::from_gradle_files(
        FormatSnapshot::with_credential_values(
            later_at,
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
        ds_sdk::gradle_files::GradleFiles {
            system_key_store: Some(FileReference::Selected { occurrence: 1 }),
            ..Default::default()
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 15,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![7, 5],
    })
    .unwrap();
    let gradle_declarations = format!(
        r#"[{{"workload":18,"occurrence":5,"observed_ns":{later_ns},"valid_from_ns":{later_ns}}}]"#
    );
    let later_review = ds_sdk::gradle_workloads::Review::new(
        later_gradle,
        &ReviewRequest::new(None, None, Some(4)).unwrap(),
        4,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 4,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan.clone(),
                gradle_declarations.as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let pair = gradle_comparison::Comparison::new(
        ds_sdk::gradle_workloads::Review::decode(&review.encode().unwrap()).unwrap(),
        later_review,
        gradle_comparison::Alignment {
            workloads: vec![gradle_comparison::WorkloadPair {
                earlier: 17,
                later: 18,
            }],
        },
    )
    .unwrap();
    let graph = pair.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut gradle =
        ds_desktop::Explorer::new(session).with_gradle_workload_comparison(pair.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| gradle.show(ctx));
    for label in [
        "Compare Gradle workloads",
        "system property key store · Active in both",
        "jvm key store · File missing from one selection",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut gradle, &output, "Workload 18");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "later.workload.consumer.18")));

    let pip_review = ds_sdk::pip_tls_workloads::Review::new(
        ds_sdk::FormatLineage::decode(&encoded).unwrap(),
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = pip_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut pip = ds_desktop::Explorer::new(session)
        .with_pip_tls_workload_review(pip_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| pip.show(ctx));
    for label in [
        "pip TLS workload references",
        "[install] · cert",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut pip, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.consumer.17")));

    use ds_sdk::pip_tls_workloads::comparison as pip_comparison;
    let later_at = "2026-03-02T00:00:00Z";
    let later_ns = ds_domain::graph::timestamp(later_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let later = ds_sdk::FormatLineage::from_pip_tls_files(
        FormatSnapshot::with_credential_values(
            later_at,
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
                cert: Some(FileReference::Deferred {}),
                client_cert: Some(FileReference::Selected { occurrence: 1 }),
            }],
        },
    )
    .unwrap()
    .with_recorded_sources(ds_sdk::RecordedFormatSources {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 15,
            completed_at: "2026-03-01T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        ordinals: vec![7, 5],
    })
    .unwrap();
    let later_declarations = format!(
        r#"[{{"workload":23,"occurrence":5,"observed_ns":{later_ns},"valid_from_ns":{later_ns}}}]"#
    );
    let later = ds_sdk::pip_tls_workloads::Review::new(
        later,
        &ReviewRequest::new(None, None, None).unwrap(),
        4,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 4,
            declarations: ds_domain::scan_lineage::ScanLineage::from_reference_bytes(
                scan,
                later_declarations.as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let comparison = pip_comparison::Comparison::new(
        ds_sdk::pip_tls_workloads::Review::decode(&pip_review.encode().unwrap()).unwrap(),
        later,
        pip_comparison::Alignment {
            workloads: vec![pip_comparison::WorkloadPair {
                earlier: 17,
                later: 23,
            }],
        },
    )
    .unwrap();
    let graph = comparison.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut pip = ds_desktop::Explorer::new(session)
        .with_pip_tls_workload_comparison(comparison.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| pip.show(ctx));
    for label in [
        "Compare pip TLS workloads",
        "[install] cert · File missing from one selection",
        "[install] client-cert · File missing from one selection",
        "Reference unresolved",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut pip, &output, "Workload 23");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "later.workload.consumer.23")));

    let inventory = ds_domain::keepass::KeepassSnapshot::decode(include_bytes!(
        "../../../fixtures/keepass-snapshot-v1.json"
    ))
    .unwrap()
    .with_recorded_source(ds_domain::keepass::RecordedKeepassSource {
        capture: ds_domain::file_objects::history::Capture {
            sequence: 14,
            completed_at: "2026-02-28T00:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 8,
        },
        vault_ordinal: 5,
        key_file_ordinal: Some(7),
    })
    .unwrap();
    let keepass_review = ds_sdk::keepass_workloads::Review::new(
        inventory,
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations: declarations.clone(),
        }),
    )
    .unwrap();
    let graph = keepass_review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut keepass = ds_desktop::Explorer::new(session)
        .with_keepass_workload_review(keepass_review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| keepass.show(ctx));
    for label in [
        "KeePass workload references",
        "Vault container · occ.00005",
        "Key file · occ.00007",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut keepass, &output, "Declared workload 17");
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.17")));

    use ds_domain::keepass::{KeepassComparison, KeepassSnapshot, RecordedKeepassSource};
    use ds_sdk::keepass_workloads::comparison::{Alignment, Comparison, WorkloadPair};
    let source =
        |sequence, completed_at: &str, vault_ordinal, key_file_ordinal| RecordedKeepassSource {
            capture: ds_domain::file_objects::history::Capture {
                sequence,
                completed_at: completed_at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 8,
            },
            vault_ordinal,
            key_file_ordinal,
        };
    let paired = KeepassComparison::decode(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap()
    .with_recorded_sources([
        source(14, "2026-02-28T00:00:00Z", 5, Some(7)),
        source(15, "2026-02-28T01:00:00Z", 7, None),
    ])
    .unwrap();
    let [earlier, later] = paired.inventories().map(|snapshot| {
        ds_sdk::keepass_workloads::Review::new(
            KeepassSnapshot::decode(&snapshot.encode().unwrap()).unwrap(),
            &ReviewRequest::new(None, None, None).unwrap(),
            3,
            Some(ds_domain::scan_lineage::ReferenceReceipt {
                sequence: 3,
                declarations: declarations.clone(),
            }),
        )
        .unwrap()
    });
    let comparison = Comparison::new(
        paired,
        earlier,
        later,
        Alignment {
            workloads: vec![WorkloadPair {
                earlier: 17,
                later: 17,
            }],
        },
    )
    .unwrap();
    let graph = comparison.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_keepass_workload_comparison(comparison.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "Earlier · capture 14",
        "Later · capture 15",
        "Key file · File missing from one selection",
        "Vault container · Active later only",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut explorer, &output, "Workload 17");
    for label in ["earlier.workload.17", "earlier.file.key"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let review = Review::new(
        ds_sdk::FormatLineage::decode(&archived).unwrap(),
        &ReviewRequest::new(None, None, None).unwrap(),
        3,
        Some(ds_domain::scan_lineage::ReferenceReceipt {
            sequence: 3,
            declarations,
        }),
    )
    .unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(
        guard,
        &graph,
        "domain.synthetic",
        ds_domain::graph::ValidationMode::Synthetic,
    )
    .unwrap();
    let mut explorer =
        ds_desktop::Explorer::new(session).with_npm_workload_review(review.report().unwrap());
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "npm workload references",
        "occ.00007 · sample.01",
        "Registry 1 · keyfile",
        "Declared workload 17",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let output = click(&mut explorer, &output, "Declared workload 17");
    for label in ["workload.consumer.17", "sample.01", "Possible path"] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_systemd_comparison() {
    use ds_domain::formats::{
        lineage::{
            environment_files::{
                EnvironmentFileBinding, EnvironmentFileCoverage, EnvironmentFileRequirement,
                EnvironmentFiles,
            },
            SystemdNameBinding, SystemdNameCoverage, SystemdNames, SystemdServiceCoverage,
        },
        CredentialValueKind, Format, FormatSnapshot,
    };
    use ds_sdk::systemd_comparison::{Alignment, Comparison, PositionPair};

    let capture = |date, target, names: Option<SystemdNames>| {
        let target_sample = if names.is_some() {
            (Format::Malformed, Default::default())
        } else {
            (
                Format::SystemdEnvironmentFile,
                CredentialValueKind::Literal.into(),
            )
        };
        let format = FormatSnapshot::with_credential_values(
            date,
            vec![
                (
                    Format::SystemdService,
                    CredentialValueKind::Reference.into(),
                ),
                target_sample,
                (Format::OtherText, Default::default()),
            ],
            None,
        )
        .unwrap();
        let services = vec![SystemdServiceCoverage {
            unmatched_absolute: 1,
            deferred: 0,
        }];
        let references = vec![(1, target)];
        match names {
            Some(names) => ds_sdk::FormatLineage::from_systemd_named_capture(
                format, services, references, names,
            ),
            None => ds_sdk::FormatLineage::from_systemd_environment_capture(
                format,
                services,
                references,
                None,
                EnvironmentFiles {
                    services: vec![EnvironmentFileCoverage {
                        unmatched_required: 1,
                        unmatched_optional: 0,
                        deferred: 0,
                    }],
                    bindings: vec![EnvironmentFileBinding {
                        workload: 1,
                        occurrence: target,
                        requirement: EnvironmentFileRequirement::Optional,
                        environment_only: false,
                    }],
                },
            ),
        }
        .unwrap()
    };
    let pair = Comparison::new(
        capture("2026-03-01T00:00:00Z", 1, None),
        capture(
            "2026-03-02T00:00:00Z",
            2,
            Some(SystemdNames {
                services: vec![SystemdNameCoverage {
                    unmatched: 1,
                    ambiguous: 1,
                }],
                bindings: vec![SystemdNameBinding {
                    workload: 1,
                    occurrence: 2,
                }],
            }),
        ),
        Alignment {
            services: vec![PositionPair {
                earlier: 0,
                later: 0,
            }],
            targets: vec![
                PositionPair {
                    earlier: 1,
                    later: 1,
                },
                PositionPair {
                    earlier: 2,
                    later: 2,
                },
            ],
        },
    )
    .unwrap();
    let report = pair.report().unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_systemd_comparison(ctx, &report)
    });
    let output = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_systemd_comparison(ctx, &report)
    });
    for label in [
        "Systemd credential reference comparison",
        "Earlier capture only",
        "Later capture only",
        "Aligned positions only",
        "sample.00 → sample.02",
        "Matched 1 · Unselected paths 1 · Deferred 0",
        "Unselected credential names 1 · Ambiguous names 1",
        "Name candidate",
        "Optional environment file",
        "Credential path also recorded",
        "Unselected environment files · Required 1 · Optional 0 · Deferred 0",
        "Target observations",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(output.platform_output.commands.is_empty());
    let show = |ctx: &egui::Context| ds_desktop::show_systemd_comparison(ctx, &report);
    let click = |output: &egui::FullOutput, label| {
        let pos = output
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap();
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, show);
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, show);
        }
        ctx.run(backdrop(960.), show)
    };
    let details = click(&output, "Target observations");
    for label in [
        "Back to references",
        "systemd-environment-file",
        "credential-value-literal",
        "Earlier · Observed",
        "Later · Unassessed · Malformed sample",
    ] {
        assert!(
            details
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let back = click(&details, "Back to references");
    assert!(back
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Earlier capture only")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_compose_comparison() {
    use ds_sdk::{
        compose_comparison::{Alignment, Comparison},
        compose_environment::{ComposeEnvironment, EnvironmentBinding},
        EnvironmentFileCoverage, EnvironmentFileRequirement,
    };
    let pair = Comparison::decode(include_bytes!(
        "../../../fixtures/compose-lineage-comparison-v1.json"
    ))
    .unwrap();
    let render = |pair: &Comparison| {
        let report = pair.report().unwrap();
        let ctx = egui::Context::default();
        let show = |ctx: &egui::Context| ds_desktop::show_compose_comparison(ctx, &report);
        let _ = ctx.run(backdrop(960.), show);
        ctx.run(backdrop(960.), show)
    };
    let output = render(&pair);
    for label in [
        "Compose secret reference comparison",
        "Both captures",
        "Earlier capture only",
        "Later capture only",
        "Use changed",
        "Service and build secret",
        "workload.2 → sample.03",
        "Target observations",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(output.platform_output.commands.is_empty());

    let [earlier, later] = pair.endpoints();
    let capture = |lineage: &ds_sdk::FormatLineage, binding| {
        let lineage = ds_sdk::FormatLineage::decode(&lineage.encode().unwrap()).unwrap();
        let mut services = vec![
            EnvironmentFileCoverage::default();
            lineage.compose_secrets().unwrap().services.len()
        ];
        services[0].unmatched_optional = 1;
        lineage
            .with_compose_environment(ComposeEnvironment {
                services,
                bindings: vec![binding],
            })
            .unwrap()
    };
    let earlier = capture(
        earlier,
        EnvironmentBinding {
            workload: 1,
            occurrence: 1,
            requirement: EnvironmentFileRequirement::Required,
        },
    );
    let later = capture(
        later,
        EnvironmentBinding {
            workload: 2,
            occurrence: 3,
            requirement: EnvironmentFileRequirement::Optional,
        },
    );
    let report = pair.report().unwrap();
    let aligned = Comparison::new(
        earlier,
        later,
        Alignment {
            services: report.alignment.services.clone(),
            targets: report.alignment.targets.clone(),
        },
    )
    .unwrap();
    let output = render(&aligned);
    for label in [
        "Compose file reference comparison",
        "Unselected environment files · Required 0 · Optional 1 · Deferred 0",
        "Required environment file",
        "Optional environment file",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_move_review() {
    use ds_domain::{
        file_objects::{
            history::{Capture, Entry, FileObservation, Page, Position},
            move_review::{Destination, RelativeLocation, Review},
        },
        snapshot::Profile,
    };

    let capture = |sequence, completed_at: &str| Capture {
        sequence,
        completed_at: completed_at.into(),
        complete: true,
        profile_registry_version: 4,
        candidates: 2,
    };
    let position = |ordinal| Position {
        ordinal,
        profile: Profile::Dotenv,
    };
    let destination = capture(3, "2026-03-03T00:00:00Z");
    let page = Page::from_window(
        capture(1, "2026-03-01T00:00:00Z"),
        position(0),
        3,
        1,
        vec![
            Entry {
                capture: capture(2, "2026-03-02T00:00:00Z"),
                location: None,
                object: FileObservation::NoTagMatch,
                membership: None,
            },
            Entry {
                capture: destination.clone(),
                location: None,
                object: FileObservation::Matched {
                    position: position(1),
                    same_path: false,
                    metadata_changed: false,
                    modified_time_changed: Some(false),
                    version_metadata_changed: None,
                },
                membership: None,
            },
        ],
    )
    .unwrap();
    let review = Review::new(
        page,
        Destination {
            capture: destination,
            position: position(1),
        },
        vec![None, Some(RelativeLocation::Destination)],
    )
    .unwrap();
    let review = Review::decode(&review.encode().unwrap()).unwrap();
    let ctx = egui::Context::default();
    let show = |ctx: &egui::Context| ds_desktop::show_move_review(ctx, &review);
    let _ = ctx.run(backdrop(960.), show);
    let output = ctx.run(backdrop(960.), show);
    for label in [
        "Possible move review",
        "Destination capture 3",
        "Gaps in recorded move evidence",
        "Matched at the selected destination",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_file_object_history() {
    use ds_domain::{
        formats::{CredentialValueKind, Format, FormatSnapshot},
        identity_lineage::snapshot::FormatSourceVerification,
    };
    use ds_sdk::{
        file_object_history::{
            Annotations, FileObservation, FormatHistory, Page, RecordedFormats,
            VerifiedFormatHistory, VerifiedFormatObservation, VerifiedFormats,
        },
        IdentityFormatDeclaration,
    };

    let mut page = Page::decode(include_bytes!(
        "../../../fixtures/file-object-history-v2.json"
    ))
    .unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_file_object_history(ctx, &page)
    });
    let output = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_file_object_history(ctx, &page)
    });
    for expected in [
        "File object history",
        "Different object tag",
        "Matching object tag at another location",
        "Modification time differed",
        "Partial coverage",
        "Through identity sequence 9",
        "Asset 7 · Version 1",
        "Asset 7 · Version 2",
        "Asset 91 · Version 1",
        "No effective declaration",
        "Withdrawn",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }

    let declaration = |membership_sequence, sequence, effective_ns, observed_at, kind| {
        let report = FormatSnapshot::with_credential_values(
            observed_at,
            vec![(Format::JsonObject, kind)],
            None,
        )
        .unwrap();
        Some(IdentityFormatDeclaration {
            membership_sequence,
            sequence,
            effective_ns,
            sample: report.sample_evidence(0),
            source_verification: None,
        })
    };
    let mut items: Vec<_> = page
        .items
        .iter()
        .map(|_| RecordedFormats {
            original_location: None,
            moved_object: None,
        })
        .collect();
    items[1].original_location = declaration(
        4,
        2,
        1772496000000000000,
        "2026-03-03T00:00:00Z",
        CredentialValueKind::Empty.into(),
    );
    items[1].moved_object = Some(IdentityFormatDeclaration {
        membership_sequence: 7,
        sequence: 3,
        effective_ns: 1772496000000000000,
        sample: None,
        source_verification: None,
    });
    let mut origin = declaration(
        1,
        1,
        1772323200000000000,
        "2026-03-01T00:00:00Z",
        CredentialValueKind::Literal.into(),
    )
    .unwrap();
    origin.source_verification = Some(FormatSourceVerification::RecordedFileVersion);
    let history = FormatHistory {
        through: 3,
        origin: Some(origin),
        items,
    };
    let header = |sequence, capture, ordinal, label, observed| VerifiedFormatObservation {
        sequence,
        capture,
        ordinal,
        sample: FormatSnapshot::with_prefix_samples(
            observed,
            vec![(label, Default::default())],
            None,
            vec![0],
        )
        .unwrap()
        .sample_evidence(0)
        .unwrap(),
    };
    let mut verified_items: Vec<_> = page
        .items
        .iter()
        .map(|_| VerifiedFormats {
            original_location: None,
            moved_object: None,
        })
        .collect();
    verified_items[1].moved_object =
        Some(header(2, 3, 1, Format::ZipHeader, "2026-03-03T00:00:00Z"));
    let verified = VerifiedFormatHistory {
        through: 2,
        origin: Some(header(
            1,
            1,
            0,
            Format::SqliteHeader,
            "2026-03-01T00:00:00Z",
        )),
        items: verified_items,
    };
    for (entry, changed) in page.items.iter_mut().zip([false, true]) {
        let FileObservation::Matched {
            version_metadata_changed,
            ..
        } = &mut entry.object
        else {
            panic!("expected matching synthetic file object");
        };
        *version_metadata_changed = Some(changed);
    }
    let page = Page::from_window_with_annotations(
        page.origin,
        page.occurrence,
        page.through,
        page.after,
        page.items,
        Annotations {
            origin_decision: page.origin_decision,
            format_evidence: Some(history),
            verified_formats: Some(verified),
        },
    )
    .unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_file_object_history(ctx, &page)
    });
    let output = ctx.run(backdrop(960.), |ctx| {
        ds_desktop::show_file_object_history(ctx, &page)
    });
    for expected in [
        "File version metadata matched",
        "File version metadata differed",
        "Through format sequence 3",
        "Declared format evidence",
        "Recorded file version matched",
        "json-object",
        "Compare declared observations",
        "Format declaration withdrawn · Sequence 3",
        "Through verified format sequence 2",
        "Verified format evidence",
        "Recorded header label changed",
        "sqlite-header",
        "zip-header",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partial_pkcs12_coverage(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{graph::ValidationMode::Synthetic, snapshot::DOMAIN, x509::X509Snapshot};

    let report = X509Snapshot::decode(
        br#"{"schema_version":9,"observed_at":1772323200,"certificates":[],
             "pkcs12_coverage":{"source":"standalone","unread_encrypted_safes":1}}"#,
    )
    .unwrap();
    let graph = report.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, DOMAIN, Synthetic).unwrap();
    let mut explorer =
        ds_desktop::Explorer::new(session).with_pkcs12_coverage(report.pkcs12_coverage().cloned());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(760.), |ctx| explorer.show_window(ctx));
    let screen = ctx.run(backdrop(760.), |ctx| explorer.show_window(ctx));
    assert!(screen
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Unread encrypted PKCS#12 safes: 1")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_recorded_certificate_sources(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                apache_auth_files::Scope,
                apache_tls_files::{ApacheTlsFiles, Declaration, Role},
                java_tls_files::JavaTlsFiles,
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        graph::ValidationMode,
        scan_lineage::{ReferenceReceipt, ScanLineage},
        x509::{
            apache_tls, workloads::Review, CertificateFile, Pkcs12Coverage, Pkcs12FileCoverage,
            RecordedCertificateSources, X509Snapshot,
        },
    };
    let snapshot = X509Snapshot::decode(include_bytes!("../../../fixtures/x509-snapshot-v1.json"))
        .unwrap()
        .with_verified_path(vec![0, 1], false)
        .unwrap()
        .with_recorded_sources(RecordedCertificateSources {
            bundle_page: None,
            capture: Capture {
                sequence: 12,
                completed_at: "2026-02-28T00:00:00Z".into(),
                complete: false,
                profile_registry_version: 4,
                candidates: 3,
            },
            files: vec![
                CertificateFile {
                    ordinal: 0,
                    certificates: vec![0, 1],
                },
                CertificateFile {
                    ordinal: 2,
                    certificates: vec![0],
                },
            ],
        })
        .unwrap();
    let java = FormatLineage::from_java_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (Format::JavaTlsProperties, Default::default()),
                (Format::Pkcs12Der, Default::default()),
            ],
            None,
        )
        .unwrap(),
        JavaTlsFiles {
            key_store: Some(FileReference::Selected { occurrence: 1 }),
            trust_store: None,
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: snapshot.recorded_sources().unwrap().capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let java = X509Snapshot::new_partial_pkcs12_inventory(
        snapshot.observed_at(),
        Vec::new(),
        Pkcs12Coverage::Recorded {
            files: vec![Pkcs12FileCoverage {
                ordinal: 0,
                unread_encrypted_safes: 1.try_into().unwrap(),
            }],
        },
        Some(RecordedCertificateSources {
            bundle_page: None,
            capture: snapshot.recorded_sources().unwrap().capture.clone(),
            files: vec![CertificateFile {
                ordinal: 0,
                certificates: vec![],
            }],
        }),
    )
    .unwrap()
    .with_java_tls_lineage(&java)
    .unwrap();
    let graph = java.graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_certificate_sources(java.recorded_sources().unwrap().clone())
        .with_pkcs12_coverage(java.pkcs12_coverage().cloned())
        .with_java_tls_stores(java.java_tls_stores().unwrap().clone());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Properties file · occ.00001",
        "PKCS#12 observed",
        "Unread encrypted PKCS#12 safes · 1",
        "Certificate positions · 0",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    use ds_domain::x509::java_tls::workloads::{Review as JavaReview, ReviewRequest};
    let request = ReviewRequest::new(
        Some("2026-02-28T00:00:00Z".into()),
        Some("2026-03-01T00:00:00Z".into()),
        None,
    )
    .unwrap();
    let earlier = JavaReview::new(java, &request, 0, None).unwrap();
    let graph = earlier.graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_certificate_sources(earlier.inventory().recorded_sources().unwrap().clone())
        .with_pkcs12_coverage(earlier.inventory().pkcs12_coverage().cloned())
        .with_java_tls_stores(earlier.inventory().java_tls_stores().unwrap().clone())
        .with_java_tls_workload_review(earlier.report().unwrap());
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Unread encrypted PKCS#12 safes · 1",
        "Certificate positions · 0",
    ] {
        assert!(!output
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, label)));
    }

    let configuration = FormatLineage::from_apache_tls_files(
        FormatSnapshot::with_credential_values(
            "2026-03-01T00:00:00Z",
            vec![
                (
                    Format::ApacheTlsConfig,
                    CredentialValueKind::Reference.into(),
                ),
                (Format::CertificateArmor, Default::default()),
            ],
            None,
        )
        .unwrap(),
        ApacheTlsFiles {
            has_includes: true,
            declarations: [Role::Certificate, Role::PrivateKey]
                .map(|role| Declaration {
                    scope: Scope::VirtualHost,
                    role,
                    file: FileReference::Selected { occurrence: 1 },
                })
                .into(),
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: snapshot.recorded_sources().unwrap().capture.clone(),
        ordinals: vec![1, 0],
    })
    .unwrap();
    let apache = apache_tls::Review::new(
        configuration,
        X509Snapshot::decode(&snapshot.encode().unwrap()).unwrap(),
        1,
    )
    .unwrap();
    let graph = apache.graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_certificate_sources(apache.sources().unwrap().clone())
        .with_apache_tls_certificate(apache.report().unwrap());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Verified Apache server certificate",
        "Declaration 1 · Virtual host",
        "Configuration · occ.00001",
        "Server certificate file · occ.00000",
        "Verified leaf version",
        "Server private key · Virtual host · Declaration 2 · occ.00000",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let observed = snapshot.observed_at() * 1_000_000_000;
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let declaration = format!(
        r#"[{{"workload":7,"occurrence":0,"observed_ns":{observed},"valid_from_ns":{observed}}}]"#
    );
    let review = Review::new(
        snapshot,
        None,
        1,
        Some(ReferenceReceipt {
            sequence: 1,
            declarations: ScanLineage::from_reference_bytes(
                fixture.scan().clone(),
                declaration.as_bytes(),
            )
            .unwrap()
            .into_references(),
        }),
    )
    .unwrap();
    let review = Review::decode(&review.encode().unwrap()).unwrap();
    let graph = review.graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_certificate_sources(review.sources().unwrap().clone())
        .with_certificate_expiry(&review)
        .unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Recorded certificate files",
        "Capture 12 · 2 of 3 file occurrences",
        "Partial metadata coverage",
        "occ.00000 · Certificate 1",
        "version.1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "occ.00000 · Certificate 0"))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| explorer.show_window(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| explorer.show_window(ctx));
    }
    let lineage = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in ["occurrence.00000.0", "file.12.occ.00000", "workload.12.7"] {
        assert!(
            lineage
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    explorer.set_view(ds_desktop::View::CertificateExpiry);
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let expiry = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Certificate expiry",
        "Evaluated 2026-03-01T00:00:00Z · Warning through 2026-03-31T00:00:00Z",
        "0 expired · 0 expiring · 2 valid · 0 not yet valid",
        "Impact · version.0",
        "Workloads 7",
        "No active workload declaration",
    ] {
        assert!(
            expiry
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let impact_button = expiry
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Impact · version.0"))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(impact_button));
    let _ = ctx.run(hover, |ctx| explorer.show_window(ctx));
    for pressed in [true, false] {
        let mut click = backdrop(960.);
        click.events.push(egui::Event::PointerButton {
            pos: impact_button,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(click, |ctx| explorer.show_window(ctx));
    }
    let impact = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "Potential impact across all recorded evidence",
        "workload.12.7",
    ] {
        assert!(
            impact
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_apache_certificate_comparison(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                apache_auth_files::Scope,
                apache_tls_files::{ApacheTlsFiles, Declaration, Role},
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        x509::{
            apache_tls, comparison::Comparison, instant, CertificateFile,
            RecordedCertificateSources, X509Snapshot,
        },
    };

    let certificates =
        Comparison::decode(include_bytes!("../../../fixtures/x509-comparison-v1.json")).unwrap();
    let make_sources = |sequence, observed_at, files| RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence,
            completed_at: instant(observed_at - 60).unwrap(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        files,
    };
    let [earlier, later] = certificates.captures();
    let earlier_sources = make_sources(
        1,
        earlier.observed_at(),
        vec![
            CertificateFile {
                ordinal: 1,
                certificates: vec![0],
            },
            CertificateFile {
                ordinal: 2,
                certificates: vec![1, 2, 0],
            },
        ],
    );
    let later_sources = make_sources(
        2,
        later.observed_at(),
        vec![
            CertificateFile {
                ordinal: 2,
                certificates: vec![0],
            },
            CertificateFile {
                ordinal: 1,
                certificates: vec![1, 2, 3],
            },
        ],
    );
    let nginx_earlier = nginx_certificate_review(earlier, &earlier_sources, vec![0, 1], 19, false);
    let nginx_later = nginx_certificate_review(later, &later_sources, vec![1, 0], 21, false);
    check_nginx_tls_certificate_review(guard, &nginx_earlier);
    let proxy = nginx_certificate_review(earlier, &earlier_sources, vec![0, 1], 19, true);
    check_nginx_tls_certificate_review(guard, &proxy);
    check_nginx_proxy_tls_workload_review(guard);
    let review = |snapshot: &X509Snapshot, sources: &RecordedCertificateSources, path| {
        let configuration = FormatLineage::from_apache_tls_files(
            FormatSnapshot::with_credential_values(
                &instant(snapshot.observed_at()).unwrap(),
                vec![
                    (
                        Format::ApacheTlsConfig,
                        CredentialValueKind::Reference.into(),
                    ),
                    (Format::CertificateDer, Default::default()),
                    (Format::Pkcs8PrivateKeyPem, Default::default()),
                ],
                None,
            )
            .unwrap(),
            ApacheTlsFiles {
                has_includes: false,
                declarations: [
                    (Role::Certificate, 1),
                    (
                        Role::PrivateKey,
                        if sources.capture.sequence == 1 { 1 } else { 2 },
                    ),
                ]
                .map(|(role, occurrence)| Declaration {
                    scope: Scope::VirtualHost,
                    role,
                    file: FileReference::Selected { occurrence },
                })
                .into(),
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: sources.capture.clone(),
            ordinals: vec![0, 1, 2],
        })
        .unwrap();
        let proof = X509Snapshot::decode(&snapshot.encode().unwrap())
            .unwrap()
            .with_verified_path(path, false)
            .unwrap()
            .with_recorded_sources(sources.clone())
            .unwrap();
        apache_tls::Review::new(configuration, proof, 1).unwrap()
    };
    let earlier = review(earlier, &earlier_sources, vec![0, 1]);
    let later = review(later, &later_sources, vec![1, 0]);
    let certificates = certificates
        .with_recorded_sources([earlier_sources, later_sources])
        .unwrap();
    check_nginx_tls_certificate_comparison(&certificates, &nginx_earlier, &nginx_later);
    check_tls_key_file_history(&certificates, &nginx_earlier, &nginx_later);
    let comparison = apache_tls::comparison::Comparison::new(certificates, earlier, later).unwrap();
    let comparison =
        apache_tls::comparison::Comparison::decode(&comparison.encode().unwrap()).unwrap();
    let report = comparison.report().unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.);
    let render =
        |ctx: &egui::Context| ds_desktop::show_apache_tls_certificate_comparison(ctx, &report);
    let text = |screen: &egui::FullOutput, label| {
        screen
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
    };
    let rendered = ctx.run(backdrop(960.), render);
    for label in [
        "Different certificate · Same public key",
        "Earlier capture 1",
        "Later capture 2",
        "Declaration 1 · Virtual host",
        "Verified leaf · version.0",
        "Verified leaf · version.1",
        "Server private key · 1 in certificate file → 1 in separate files",
    ] {
        assert!(text(&rendered, label).is_some(), "{label}");
    }
    assert!(text(&rendered, "Trust anchor · version.1").is_none());
    let click = |ctx: &egui::Context, screen: &egui::FullOutput, width, label| {
        let pos = text(screen, label).unwrap();
        let mut hover = backdrop(width);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, render);
        for pressed in [true, false] {
            let mut input = backdrop(width);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, render);
        }
        ctx.run(backdrop(width), render)
    };
    let earlier_open = click(&ctx, &rendered, 960., "Earlier verified chain");
    for label in [
        "Server certificate · version.0",
        "Declared certificate file",
        "capture.1.occ.00001.certificate.0",
        "capture.1.occ.00002.certificate.2",
        "Trust anchor · version.1",
        "capture.1.occ.00002.certificate.0",
    ] {
        assert!(text(&earlier_open, label).is_some(), "{label}");
    }
    assert!(text(&earlier_open, "Server certificate · version.1").is_none());
    assert!(text(&earlier_open, "capture.1.occ.00002.certificate.1").is_none());
    let duplicate = text(&earlier_open, "capture.1.occ.00002.certificate.2").unwrap();
    let anchor = text(&earlier_open, "Trust anchor · version.1").unwrap();
    assert!(anchor.y > duplicate.y);
    let both_open = click(&ctx, &earlier_open, 960., "Later verified chain");
    assert!(text(&both_open, "Server certificate · version.1").is_some());
    assert!(text(&both_open, "Trust anchor · version.0").is_some());
    assert!(text(&both_open, "capture.2.occ.00001.certificate.0").is_some());
    assert!(text(&both_open, "capture.2.occ.00002.certificate.0").is_some());
    assert!(both_open.platform_output.commands.is_empty());

    let narrow_ctx = egui::Context::default();
    narrow_ctx.style_mut(|style| style.animation_time = 0.);
    let narrow = narrow_ctx.run(backdrop(420.), render);
    let first = text(&narrow, "Earlier capture 1").unwrap();
    let second = text(&narrow, "Later capture 2").unwrap();
    assert!(
        second.y > first.y,
        "captures should stack in a narrow window"
    );
    let narrow_open = click(&narrow_ctx, &narrow, 420., "Earlier verified chain");
    assert!(text(&narrow_open, "capture.1.occ.00001.certificate.0").is_some());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn nginx_certificate_review(
    certificate: &ds_domain::x509::X509Snapshot,
    sources: &ds_domain::x509::RecordedCertificateSources,
    path: Vec<usize>,
    workload: u16,
    proxy: bool,
) -> ds_domain::x509::nginx_tls::Review {
    use ds_domain::{
        formats::{
            lineage::{
                nginx_tls_files::{Declaration, NginxTlsFiles, Role, Scope},
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        graph::timestamp,
        scan_lineage::{ReferenceReceipt, ScanLineage},
        x509::{
            instant,
            nginx_tls::{Request, Review},
            CertificateFile, RecordedCertificateSources, X509Snapshot,
        },
    };

    let at = instant(certificate.observed_at()).unwrap();
    let format = FormatSnapshot::with_credential_values(
        &at,
        vec![
            (
                Format::NginxTlsConfig,
                CredentialValueKind::Reference.into(),
            ),
            (Format::CertificatePem, Default::default()),
            (Format::Pkcs8PrivateKeyPem, Default::default()),
        ],
        None,
    )
    .unwrap();
    let lineage = FormatLineage::from_nginx_tls_files(
        format,
        NginxTlsFiles {
            has_includes: true,
            declarations: [
                (
                    2,
                    if proxy {
                        Role::ProxyCertificate
                    } else {
                        Role::Certificate
                    },
                    1,
                ),
                (
                    4,
                    if proxy {
                        Role::ProxyCertificate
                    } else {
                        Role::Certificate
                    },
                    1,
                ),
                (
                    2,
                    if proxy {
                        Role::ProxyPrivateKey
                    } else {
                        Role::PrivateKey
                    },
                    if sources.capture.sequence == 1 { 1 } else { 2 },
                ),
            ]
            .map(|(block, role, occurrence)| Declaration {
                scope: Scope::Server,
                block: Some(block),
                role,
                file: FileReference::Selected { occurrence },
            })
            .into(),
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: sources.capture.clone(),
        ordinals: vec![0, 1, 2],
    })
    .unwrap();
    let proof = if proxy {
        X509Snapshot::decode(include_bytes!(
            "../../../fixtures/x509-client-uri-snapshot-v2.json"
        ))
        .unwrap()
        .with_recorded_sources(RecordedCertificateSources {
            bundle_page: None,
            capture: sources.capture.clone(),
            files: vec![
                CertificateFile {
                    ordinal: 1,
                    certificates: vec![0],
                },
                CertificateFile {
                    ordinal: 2,
                    certificates: vec![1],
                },
            ],
        })
    } else {
        X509Snapshot::decode(&certificate.encode().unwrap())
            .unwrap()
            .with_verified_path(path, false)
            .unwrap()
            .with_recorded_sources(sources.clone())
    }
    .unwrap();
    let request =
        Request::decode(br#"{"schema_version":1,"certificate_report":"synthetic-proof"}"#).unwrap();
    let ns = timestamp(&sources.capture.completed_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let declarations = format!(
        r#"[{{"workload":{workload},"occurrence":0,"observed_ns":{ns},"valid_from_ns":{ns}}}]"#
    );
    let receipt = ReferenceReceipt {
        sequence: 1,
        declarations: ScanLineage::from_reference_bytes(
            fixture.scan().clone(),
            declarations.as_bytes(),
        )
        .unwrap()
        .into_references(),
    };
    Review::new(lineage, proof, &request, 1, Some(receipt)).unwrap()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_nginx_proxy_tls_workload_review(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{
            lineage::{
                nginx_proxy_tls_workloads::{Review, ReviewRequest},
                nginx_tls_files::{Declaration, NginxTlsFiles, Role, Scope},
                FileReference, FormatLineage, RecordedFormatSources,
            },
            CredentialValueKind, Format, FormatSnapshot,
        },
        scan_lineage::{ReferenceReceipt, ScanLineage},
    };

    let at = "2023-11-14T22:13:23Z";
    let format = FormatSnapshot::with_credential_values(
        at,
        vec![
            (
                Format::NginxTlsConfig,
                CredentialValueKind::Reference.into(),
            ),
            (Format::CertificateDer, Default::default()),
        ],
        None,
    )
    .unwrap();
    let lineage = FormatLineage::from_nginx_tls_files(
        format,
        NginxTlsFiles {
            has_includes: true,
            declarations: vec![
                Declaration {
                    scope: Scope::Location,
                    block: Some(2),
                    role: Role::ProxyCertificate,
                    file: FileReference::Selected { occurrence: 1 },
                },
                Declaration {
                    scope: Scope::Location,
                    block: Some(2),
                    role: Role::ProxyRevocationList,
                    file: FileReference::Deferred {},
                },
            ],
        },
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: Capture {
            sequence: 10,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 2,
        },
        ordinals: vec![1, 0],
    })
    .unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let receipt = ReferenceReceipt {
        sequence: 1,
        declarations: fixture.into_references(),
    };
    let review = Review::new(
        lineage,
        &ReviewRequest::new(None, None, None).unwrap(),
        1,
        Some(receipt),
    )
    .unwrap();
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, "domain.synthetic", graph.mode()).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_nginx_proxy_tls_workload_review(review.report().unwrap());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "NGINX proxy TLS workload references",
        "Proxy client certificate · Location block 2",
        "Declared workload 7",
        "Unresolved proxy TLS files",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_nginx_tls_certificate_review(
    guard: &ds_isolation::OfflineGuard,
    review: &ds_domain::x509::nginx_tls::Review,
) {
    use ds_domain::{graph::ValidationMode::Synthetic, snapshot::DOMAIN};
    let graph = review.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, DOMAIN, Synthetic).unwrap();
    let report = review.report().unwrap();
    let proxy = report.verified_path.usage.is_some();
    let mut explorer = ds_desktop::Explorer::new(session).with_nginx_tls_certificate_review(report);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show_window(ctx));
    for label in [
        "NGINX TLS certificate dependencies",
        if proxy {
            "Verified proxy client leaf"
        } else {
            "Verified server leaf"
        },
        "Leaf · occ.00001 · position 0",
        "Server block 2 · Certificate declaration 1",
        "Server block 4 · Certificate declaration 2",
        if proxy {
            "Proxy client private key · Server block 2 · Declaration 3 · occ.00001"
        } else {
            "Server private key · Server block 2 · Declaration 3 · occ.00001"
        },
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Leaf · occ.00002 · position 2")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_nginx_tls_certificate_comparison(
    certificates: &ds_domain::x509::comparison::Comparison,
    earlier: &ds_domain::x509::nginx_tls::Review,
    later: &ds_domain::x509::nginx_tls::Review,
) {
    let pairing =
        br#"{"earlier":2,"later":1,"alignment":{"workloads":[{"earlier":19,"later":21}]}}"#;
    let records = [
        certificates.encode().unwrap(),
        earlier.encode().unwrap(),
        later.encode().unwrap(),
        pairing.to_vec(),
    ]
    .join(&b'\n');
    let comparison =
        ds_sdk::nginx_tls_certificates::comparison::Comparison::from_records(&records).unwrap();
    let report = comparison.report().unwrap();
    let ctx = egui::Context::default();
    let render =
        |ctx: &egui::Context| ds_desktop::show_nginx_tls_certificate_comparison(ctx, &report);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Compare NGINX server certificates",
        "Different certificate · Same public key",
        "Server block 4 · Certificate declaration 2",
        "Server block 2 · Certificate declaration 1",
        "Aligned workload declarations",
        "Workload 19 · Configuration → Workload 21 · Configuration",
        "Server private key · No declarations → 1 in separate files",
        "Server private key · Server block 2 · Declaration 3 · occ.00002",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let narrow = egui::Context::default().run(backdrop(420.), render);
    let position = |label| {
        narrow
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap()
    };
    assert!(position("Earlier capture 1").y < position("Later capture 2").y);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_tls_key_file_history(
    certificates: &ds_domain::x509::comparison::Comparison,
    earlier: &ds_domain::x509::nginx_tls::Review,
    later: &ds_domain::x509::nginx_tls::Review,
) {
    use ds_domain::x509::{
        tls_key_history::{
            Comparison, ObjectEvidence, Selection, Snapshot, TlsConfigurationKind,
            TlsKeyFileHistory,
        },
        TlsKeyRole,
    };
    let records = [
        certificates.encode().unwrap(),
        earlier.encode().unwrap(),
        later.encode().unwrap(),
        br#"{"earlier":1,"later":1,"alignment":{"workloads":[]}}"#.to_vec(),
    ]
    .join(&b'\n');
    let comparison =
        ds_sdk::nginx_tls_certificates::comparison::Comparison::from_records(&records).unwrap();
    let report = comparison.report().unwrap();
    let snapshot = Snapshot::new(
        TlsKeyFileHistory {
            configuration: TlsConfigurationKind::Nginx,
            role: TlsKeyRole::PrivateKey,
            earlier: Selection {
                capture: report.earlier.capture.clone(),
                declaration: 3,
                ordinal: 1,
            },
            later: Selection {
                capture: report.later.capture.clone(),
                declaration: 3,
                ordinal: 2,
            },
            same_recorded_location: Some(false),
            object: ObjectEvidence::MatchingTag {
                metadata_changed: true,
                modified_time_changed: Some(true),
            },
        },
        Comparison::Nginx {
            certificate_comparison: Box::new(comparison),
        },
    )
    .unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_tls_key_file_history(ctx, &snapshot);
    let _ = ctx.run(backdrop(760.), render);
    let rendered = ctx.run(backdrop(760.), render);
    for label in [
        "Declared key file history",
        "Earlier capture 1 · Declaration 3 · occ.00001",
        "Later capture 2 · Declaration 3 · occ.00002",
        "Different recorded locations",
        "Same recorded file object",
        "Recorded size or profile changed",
        "Compare NGINX server certificates",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_x509_request_comparison(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        graph::ValidationMode::Synthetic,
        snapshot::DOMAIN,
        x509::{
            request::{Comparison, RecordedSources},
            Algorithm,
        },
    };

    let at = ds_domain::graph::timestamp("2026-03-01T00:00:00Z")
        .unwrap()
        .timestamp();
    let recorded = Comparison::new(at, Algorithm::Ed25519, Algorithm::Ed25519, true)
        .unwrap()
        .with_recorded_sources(RecordedSources {
            capture: Capture {
                sequence: 17,
                completed_at: "2026-02-28T23:59:59Z".into(),
                complete: false,
                profile_registry_version: ds_domain::PROFILE_REGISTRY_VERSION,
                candidates: 8,
            },
            request_ordinal: 6,
            certificate_ordinal: 2,
        })
        .unwrap();
    let report = Comparison::decode(&recorded.encode().unwrap()).unwrap();
    let graph = report.graph().unwrap();
    let explorer = || {
        let session = ds_sdk::Session::bind(guard, &graph, DOMAIN, Synthetic).unwrap();
        ds_desktop::Explorer::new(session).with_x509_request_comparison(&report)
    };
    let text = |screen: &egui::FullOutput, label| {
        screen
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
    };
    let ctx = egui::Context::default();
    let mut wide = explorer();
    let rendered = ctx.run(backdrop(960.), |ctx| wide.show_window(ctx));
    for label in [
        "Same encoded public key",
        "Capture 17",
        "Partial metadata coverage",
        "capture.17.occ.00006",
        "capture.17.occ.00002.certificate.0",
        "Request signature verified in the source worker",
        "Ed25519",
    ] {
        assert!(text(&rendered, label).is_some(), "{label}");
    }
    assert!(
        text(&rendered, "Certificate").unwrap().x
            > text(&rendered, "Certificate request").unwrap().x
    );
    let click = |ctx: &egui::Context,
                 width,
                 screen: &egui::FullOutput,
                 explorer: &mut ds_desktop::Explorer<'_>,
                 label| {
        let pos = text(screen, label).unwrap();
        let mut hover = backdrop(width);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| explorer.show_window(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(width);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| explorer.show_window(ctx));
        }
        ctx.run(backdrop(width), |ctx| explorer.show_window(ctx))
    };
    let in_content = |screen: &egui::FullOutput, label| {
        screen
            .shapes
            .iter()
            .any(|clip| clip.clip_rect.min.x > 200. && has_text(&clip.shape, label))
    };
    let lineage = click(&ctx, 960., &rendered, &mut wide, "Certificate file lineage");
    assert!(in_content(&lineage, "occurrence.certificate"));
    assert!(in_content(&lineage, "version.certificate"));
    assert!(text(&lineage, "Request file lineage").is_none());
    let review = click(&ctx, 960., &lineage, &mut wide, "Compare request");
    let impact = click(&ctx, 960., &review, &mut wide, "Shared key impact");
    assert!(text(&impact, "Potential impact across all recorded evidence").is_some());
    for node in ["key-version.0", "version.request", "version.certificate"] {
        assert!(in_content(&impact, node), "{node}");
    }
    assert!(impact.platform_output.commands.is_empty());

    let unbound = Comparison::new(at, Algorithm::Ec, Algorithm::Rsa, false).unwrap();
    let unbound = Comparison::decode(&unbound.encode().unwrap()).unwrap();
    let graph = unbound.graph().unwrap();
    let session = ds_sdk::Session::bind(guard, &graph, DOMAIN, Synthetic).unwrap();
    let mut narrow = ds_desktop::Explorer::new(session).with_x509_request_comparison(&unbound);
    let narrow_ctx = egui::Context::default();
    let rendered = narrow_ctx.run(backdrop(520.), |ctx| narrow.show_window(ctx));
    for label in [
        "Different encoded public keys",
        "position.0",
        "position.1",
        "Request key impact",
        "Certificate key impact",
    ] {
        assert!(text(&rendered, label).is_some(), "{label}");
    }
    assert!(text(&rendered, "Shared key impact").is_none());
    assert!(text(&rendered, "Capture 17").is_none());
    assert!(
        text(&rendered, "Certificate").unwrap().y
            > text(&rendered, "Certificate request").unwrap().y
    );
    let certificate_impact = click(
        &narrow_ctx,
        520.,
        &rendered,
        &mut narrow,
        "Certificate key impact",
    );
    assert!(in_content(&certificate_impact, "key-version.1"));
    assert!(in_content(&certificate_impact, "version.certificate"));
    assert!(!in_content(&certificate_impact, "version.request"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_reuse_review() {
    let review = ds_sdk::reuse_review::Review::decode(include_bytes!(
        "../../../fixtures/reuse-review-v1.json"
    ))
    .unwrap();
    let mut view = ds_desktop::ReuseReview::new(review);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    for expected in [
        "Synthetic credential reuse review",
        "Through identity sequence 4",
        "Equal password specimens",
        "Asset 7 · Version 1",
        "Asset 9 · Version 1",
        "Different declared assets",
        "Same declared version",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, expected)),
            "{expected}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_recorded_reuse_review() {
    use ds_domain::{
        credential_reuse::{CredentialKind, RecordedCapture, RecordedOrigins, ReuseSnapshot},
        identity_lineage::journal::{Decision, DecisionQuery, Event, RecordedEvent},
        scan_lineage::{ReferenceReceipt, ScanLineage},
    };
    use ds_sdk::reuse_review::{Binding, Review};

    let report = ReuseSnapshot::recorded(
        "2026-03-03T00:00:00Z",
        ["2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"],
        RecordedOrigins {
            earlier: RecordedCapture {
                sequence: 10,
                candidates: 1,
                ordinals: vec![0],
            },
            later: RecordedCapture {
                sequence: 11,
                candidates: 2,
                ordinals: vec![1],
            },
        },
        &[CredentialKind::Token; 2],
        &[0, 0],
    )
    .unwrap();
    let bindings = (0..2)
        .map(|slot| {
            let (run, ordinal) = report.recorded_occurrence(usize::from(slot)).unwrap();
            let effective_ns = report.specimen_observed_ns(slot).unwrap();
            let run = run as u32;
            let declaration = (slot == 1).then_some(RecordedEvent {
                sequence: 2,
                recorded_ns: effective_ns,
                declaration: Event {
                    schema_version: 1,
                    run,
                    ordinal,
                    event: 2,
                    prior: Some(1),
                    asset: 0,
                    version: 0,
                    effective_ns,
                },
            });
            let decision = Decision::new(
                DecisionQuery {
                    schema_version: 1,
                    run,
                    ordinal,
                    effective_ns,
                    through: Some(2),
                },
                2,
                slot == 1,
                declaration,
            )
            .unwrap();
            Binding {
                slot,
                capture_completed_ns: effective_ns,
                decision,
            }
        })
        .collect();
    let captured_ns = report.specimen_observed_ns(0).unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let declarations = format!(
        r#"[{{"workload":19,"occurrence":0,"observed_ns":{captured_ns},"valid_from_ns":{captured_ns}}}]"#
    );
    let receipt = ReferenceReceipt {
        sequence: 3,
        declarations: ScanLineage::from_reference_bytes(
            fixture.scan().clone(),
            declarations.as_bytes(),
        )
        .unwrap()
        .into_references(),
    };
    let review = Review::for_recorded_occurrences(report, 2, bindings)
        .unwrap()
        .with_workload_references(3, [Some(receipt), None])
        .unwrap();
    let mut view = ds_desktop::ReuseReview::new(Review::decode(&review.encode().unwrap()).unwrap());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    let output = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    for label in [
        "Equal token specimens",
        "Identity relationship unresolved",
        "No effective identity declaration",
        "Identity withdrawn",
        "Capture 10 · occ.00000",
        "Capture 11 · occ.00001 · Event 2",
        "Partial capture coverage",
        "Through workload sequence 3",
        "Declared workloads 19",
        "No active declared workloads",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Rotation review"))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| view.show_window(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| view.show_window(ctx));
    }
    let rotation = ctx.run(backdrop(960.), |ctx| view.show_window(ctx));
    for label in [
        "Selected occurrence",
        "Capture 11 · 1 of 2 occurrences compared · 2026-03-02T00:00:00+00:00",
        "Workload receipt 3 · 1 declarations",
        "Declared workloads to review",
        "Capture 10 · Workload 19 · Slots 00",
        "Compared across captures",
        "Identity withdrawn",
    ] {
        assert!(
            rotation
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_format_reconciliation() {
    use ds_domain::scan_lineage::{ReferenceReceipt, ScanLineage};
    use ds_sdk::{
        format_reconciliation::{CredentialFilter, ObjectCoverage, ObjectEvidence, Page},
        FormatEvidence,
    };
    let bytes = br#"{
        "schema_version":1,
        "first":{"sequence":1,"completed_at":"2026-03-01T00:00:00Z",
            "complete":true,"profile_registry_version":4,"candidates":1},
        "second":{"sequence":2,"completed_at":"2026-03-02T00:00:00Z",
            "complete":false,"profile_registry_version":4,"candidates":1},
        "window":{"through":2,"after":null,"next_after":null,"examined":1,
            "filter":{"profile":null,"status":null,"evidence":null}},
        "items":[{"status":"metadata_equal",
            "first":{"position":{"ordinal":0,"profile":"unprofiled-file"},
                "observation":{"sequence":1,"capture":1,"ordinal":0,"sample":{
                    "position":0,"observed_at":"2026-03-01T00:00:00Z","rule_version":22,
                    "prefix_only":true,"observations":["sqlite-header","prefix-sample"]}}},
            "second":{"position":{"ordinal":0,"profile":"unprofiled-file"},
                "observation":{"sequence":2,"capture":2,"ordinal":0,"sample":{
                    "position":0,"observed_at":"2026-03-02T00:00:00Z","rule_version":22,
                    "prefix_only":true,"observations":["zip-header","prefix-sample"]}}}}]
    }"#;
    let page = Page::decode(bytes).unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_format_reconciliation(ctx, &page);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Verified format reconciliation",
        "Partial metadata coverage",
        "Recorded observations changed",
        "Size and profile matched",
        "sqlite-header",
        "zip-header",
        "Header sample",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let mut moved = Page::decode(bytes).unwrap();
    moved.second.candidates = 2;
    moved.window.filter.credential = CredentialFilter::new(
        FormatEvidence::from_label("potential-credential-field").unwrap(),
        None,
    );
    let entry = &mut moved.items[0];
    entry.object_evidence = Some(ObjectEvidence::MatchedAtDifferentLocation);
    let target = entry.second.as_mut().unwrap();
    target.position.ordinal = 1;
    target.observation.as_mut().unwrap().ordinal = 1;
    let page = Page::with_object_coverage(
        moved.first,
        moved.second,
        moved.window,
        moved.items,
        Some(ObjectCoverage {
            first_tagged: 1,
            second_tagged: 2,
            moved_only: true,
        }),
    )
    .unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let lineage = ScanLineage::from_reference_bytes(
        fixture.scan().clone(),
        br#"[{"workload":17,"occurrence":1,"observed_ns":1772496000000000000,
            "valid_from_ns":1772496000000000000,"valid_to_ns":1772496060000000000}]"#,
    )
    .unwrap();
    let page = page
        .with_workload_references(
            1,
            [
                None,
                Some(ReferenceReceipt {
                    sequence: 1,
                    declarations: lineage.into_references(),
                }),
            ],
        )
        .unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let render = |ctx: &egui::Context| ds_desktop::show_format_reconciliation(ctx, &page);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Tagged occurrences · First 1 of 1 · Second 2 of 2",
        "Matching tag at a different location",
        "occ.00001",
        "potential-credential-field",
        "Unassessed · Header sample",
        "Rule comparison unavailable · Unassessed sample",
        "Through reference receipt 1",
        "Capture reference totals · First 0 · Second 1",
        "Declared workload references · First 0 · Second 1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let click =
        |screen: &egui::FullOutput, label| click_reference_control(&ctx, screen, label, render);
    let output = click(&output, "Declared workload references · First 0 · Second 1");
    for label in [
        "workload.2.17",
        "Observed 2026-03-03T00:00:00+00:00",
        "Declared from 2026-03-03T00:00:00+00:00 until 2026-03-03T00:01:00+00:00",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let dates = click(&output, "Reference dates");
    let selected = click(&dates, "Apply dates");
    assert!(selected.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "Effective workload references · First 0 · Second 0"
    )));
    assert!(!selected
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.2.17")));
    let all = click(&selected, "Show all declarations");
    assert!(all.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "Declared workload references · First 0 · Second 1"
    )));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn click_reference_control(
    ctx: &egui::Context,
    screen: &egui::FullOutput,
    label: &str,
    render: impl Fn(&egui::Context),
) -> egui::FullOutput {
    let pos = screen
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, label))
        .unwrap_or_else(|| panic!("missing control {label}"));
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, &render);
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, &render);
    }
    ctx.run(backdrop(960.), render)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_paired_occurrence_formats() {
    use ds_domain::formats::occurrence_review::transfer::paired::Comparison;

    let comparison = Comparison::decode(include_bytes!(
        "../../../fixtures/paired-occurrence-formats-v1.json"
    ))
    .unwrap();
    let report = comparison.report().unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let render = |ctx: &egui::Context| ds_desktop::show_paired_occurrence_formats(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Archived occurrence comparison",
        "Capture 20 to 7",
        "Through format receipt 22",
        "occ.00001",
        "occ.00004",
        "Recorded observations changed",
        "Rule evidence observed only in first capture",
        "Verified observation missing",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let referenced = Comparison::decode(
        br#"{
        "schema_version":2,
        "earlier":{"sequence":20,"completed_at":"2026-03-01T10:00:00Z","complete":true,
            "profile_registry_version":4,"candidates":5},
        "later":{"sequence":7,"completed_at":"2026-03-02T10:00:00Z","complete":false,
            "profile_registry_version":4,"candidates":5},
        "through":22,
        "pairs":[{
            "earlier":{"position":{"ordinal":1,"profile":"unprofiled-file"},"observation":null},
            "later":{"position":{"ordinal":4,"profile":"dotenv"},"observation":null}
        }],
        "references":{
            "through":6,
            "first":{"summary":{"receipt":null,"declared":0},"items":[]},
            "second":{"summary":{"receipt":6,"declared":1},"items":[{
                "occurrence":4,"workload":12,"observed_ns":1772449200000000000,
                "valid_from_ns":1772445600000000000
            }]}
        }
    }"#,
    )
    .unwrap();
    let report = referenced.report().unwrap();
    let render = |ctx: &egui::Context| ds_desktop::show_paired_occurrence_formats(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Through workload receipt 6",
        "Declared workload references · First 0 · Second 1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let click =
        |screen: &egui::FullOutput, label| click_reference_control(&ctx, screen, label, render);
    let expanded = click(&output, "Declared workload references · First 0 · Second 1");
    assert!(expanded
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "workload.7.12")));
    let dates = click(&expanded, "Reference dates");
    let selected = click(&dates, "Apply dates");
    assert!(selected.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "Effective workload references · First 0 · Second 0"
    )));
    let all = click(&selected, "Show all declarations");
    assert!(all.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "Declared workload references · First 0 · Second 1"
    )));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_occurrence_format_history() {
    use ds_domain::formats::occurrence_review::transfer::history::Page;

    let bytes = br#"{
      "schema_version":1,
      "capture":{"sequence":58,"completed_at":"2023-11-14T22:13:21Z","complete":false,
        "profile_registry_version":4,"candidates":3},
      "position":{"ordinal":1,"profile":"unprofiled-file"},
      "through":7,"after":0,"next_after":null,
      "items":[
        {"sequence":7,"source_sequence":4,"sample":{"position":0,"observed_at":"2023-11-14T22:13:22Z",
          "rule_version":22,"prefix_only":true,"observations":["unrecognized-header","prefix-sample"]}},
        {"sequence":2,"source_sequence":12,"sample":{"position":0,"observed_at":"2023-11-14T22:13:23Z",
          "rule_version":22,"prefix_only":true,"observations":["sqlite-header","prefix-sample"]}}
      ]
    }"#;
    let page = Page::decode(bytes).unwrap();
    let text = std::str::from_utf8(bytes).unwrap();
    for (field, invalid) in [
        ("\"through\":7", "\"through\":6"),
        ("\"source_sequence\":12", "\"source_sequence\":3"),
        (
            "\"sequence\":2,\"source_sequence\"",
            "\"sequence\":7,\"source_sequence\"",
        ),
        ("\"next_after\":null", "\"next_after\":12"),
    ] {
        assert!(
            Page::decode(text.replace(field, invalid).as_bytes()).is_none(),
            "{field}"
        );
    }
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_occurrence_format_history(ctx, &page);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Occurrence format history",
        "occ.00001",
        "Through receipt 7",
        "Source sequence 4",
        "Source sequence 12",
        "Prefix only",
        "sqlite-header",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = |label| {
        output
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap()
    };
    assert!(pos("Source sequence 4").y < pos("Source sequence 12").y);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_occurrence_format_review() {
    use ds_domain::{
        file_objects::history::Position,
        formats::{
            occurrence_review::{
                CaptureAssessment, Coverage, Entry, EvidenceMatches, Filter, Observation, Page,
                ReadGap, Window,
            },
            CredentialValueKind, Format, FormatEvidence, FormatSnapshot,
        },
    };
    let view = br#"{
        "schema_version":2,
        "capture":{"sequence":1,"completed_at":"2023-11-14T22:13:21Z","complete":false,
            "profile_registry_version":4,"candidates":4},
        "coverage":{"observed":1,"awaiting_observation":1,"above_read_limit":1,"untracked":1},
        "window":{"through":2,"after":null,"next_after":null,"filter":{"kind":"all"}},
        "items":[
            {"position":{"ordinal":0,"profile":"unprofiled-file"},
             "observation":{"status":"observed","sequence":2,"sample":{
                "position":0,"observed_at":"2023-11-14T22:13:22Z","rule_version":22,
                "prefix_only":true,"observations":["sqlite-header","prefix-sample"]}}},
            {"position":{"ordinal":1,"profile":"dotenv"},"observation":{"status":"awaiting_observation"}},
            {"position":{"ordinal":2,"profile":"unprofiled-file"},"observation":{"status":"above_read_limit"}},
            {"position":{"ordinal":3,"profile":"unprofiled-file"},"observation":{"status":"untracked"}}
        ]
    }"#;
    let page = Page::decode(view).unwrap();
    let local = Page::decode(view).unwrap().with_local_catalog().unwrap();
    let local_ctx = egui::Context::default();
    let show_local = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &local);
    let _ = local_ctx.run(backdrop(960.), show_local);
    let local_output = local_ctx.run(backdrop(960.), show_local);
    assert!(local_output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Source: local catalog")));
    assert!(!local_output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Source: synthetic fixture")));
    let mut gaps = Page::decode(view).unwrap();
    let prefix = Filter::ReadGap {
        gap: ReadGap::PrefixOnly,
    };
    gaps.items
        .retain(|entry| prefix.includes(&entry.observation));
    let gaps = Page::new_with_read_coverage(
        gaps.capture,
        gaps.coverage,
        Window {
            filter: prefix,
            ..gaps.window
        },
        gaps.items,
        None,
        Some(1),
    )
    .unwrap();
    let ctx = egui::Context::default();
    let show_gaps = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &gaps);
    let _ = ctx.run(backdrop(960.), show_gaps);
    let output = ctx.run(backdrop(960.), show_gaps);
    for label in [
        "Read gap filter · Header-only reads",
        "Files matching this filter · 1",
        "occ.00000",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.00001")));
    let mut source = Page::decode(view).unwrap();
    let selected = ds_sdk::Profile::UnprofiledFile;
    source
        .items
        .retain(|entry| entry.position.profile == selected);
    let profile = Page::new_with_profile_coverage(
        source.capture,
        source.coverage,
        Window {
            filter: Filter::All.with_profile(selected),
            ..source.window
        },
        source.items,
        Some(Coverage {
            observed: 1,
            awaiting_observation: 0,
            above_read_limit: 1,
            untracked: 1,
        }),
    )
    .unwrap();
    let ctx = egui::Context::default();
    let show_profile =
        |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &profile);
    let _ = ctx.run(backdrop(960.), show_profile);
    let output = ctx.run(backdrop(960.), show_profile);
    assert!(output.shapes.iter().any(|clip| has_text(
        &clip.shape,
        "unprofiled-file · 1 observed · 0 awaiting observation · 1 untracked · 1 above whole-file read limit",
    )));
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.00001")));
    let cargo = Format::CargoRegistryCredentials;
    let literal = CredentialValueKind::Literal;
    let sample = FormatSnapshot::with_credential_values(
        "2023-11-14T22:13:22Z",
        vec![(cargo, literal.into())],
        None,
    )
    .unwrap()
    .sample_evidence(0)
    .unwrap();
    let paired = Page::new(
        Page::decode(view).unwrap().capture,
        page.coverage,
        Window {
            filter: Filter::EvidencePair {
                first: FormatEvidence::Detected(cargo),
                second: FormatEvidence::CredentialValue(literal),
            },
            ..page.window
        },
        vec![Entry {
            position: Position {
                ordinal: 0,
                profile: selected,
            },
            observation: Observation::Observed {
                sequence: 2,
                sample,
            },
        }],
    )
    .unwrap()
    .with_evidence_matches(EvidenceMatches {
        occurrences: 1,
        prefixes: 0,
        before_page: 0,
    })
    .unwrap();
    let ctx = egui::Context::default();
    let show_pair = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &paired);
    let _ = ctx.run(backdrop(960.), show_pair);
    let output = ctx.run(backdrop(960.), show_pair);
    for label in [
        "Evidence filter",
        "cargo-registry-credentials",
        "credential-value-literal",
        "Files matching this filter · 1 · 0 header-only",
        "occ.00000",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(!output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.00001")));
    let uri = FormatEvidence::from_label("credential-pattern-uri-user-password").unwrap();
    let older = page.credential_coverage(uri).unwrap();
    assert_eq!(
        older.occurrences[0].status,
        ds_sdk::credential_coverage::Status::Unassessed {
            reason: ds_sdk::credential_coverage::UnassessedReason::RuleVersion,
        }
    );
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &page);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Occurrence format review",
        "1 awaiting observation",
        "Partial metadata coverage",
        "Recorded file version matched",
        "sqlite-header",
        "Above whole-file read limit",
        "Prefix only",
        "File version unavailable",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    assert!(output.platform_output.commands.is_empty());
    let click = |screen: &egui::FullOutput, label| {
        let pos = screen
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap();
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, render);
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, render);
        }
        ctx.run(backdrop(960.), render)
    };
    let menu = click(&output, "Choose a credential rule");
    let filtered = click(&menu, "potential-credential-field");
    for label in [
        "Page · 0 observed · 0 no match · 4 unassessed",
        "Unassessed · Header sample",
        "Unassessed · Awaiting observation",
        "Unassessed · Above whole-file read limit",
        "Unassessed · File version unavailable",
    ] {
        assert!(
            filtered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let mut encrypted = Page::decode(view).unwrap();
    encrypted.items[0].observation = Observation::Observed {
        sequence: 2,
        sample: FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:22Z",
            vec![(Format::AnsibleVaultEnvelope, Default::default())],
            None,
        )
        .unwrap()
        .sample_evidence(0)
        .unwrap(),
    };
    let mut coverage = CaptureAssessment::new(uri).unwrap();
    for item in &encrypted.items {
        coverage.record(&item.observation).unwrap();
    }
    let encrypted = Page::new(
        encrypted.capture,
        encrypted.coverage,
        encrypted.window,
        encrypted.items,
    )
    .unwrap()
    .with_capture_assessment(coverage)
    .unwrap();
    let ctx = egui::Context::default();
    let show = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &encrypted);
    let _ = ctx.run(backdrop(960.), show);
    let output = ctx.run(backdrop(960.), show);
    assert!(output
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Unassessed · Encrypted content")));

    let mut registry = Page::decode(view).unwrap();
    registry.items[0].observation = Observation::Observed {
        sequence: 2,
        sample: FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:22Z",
            vec![(
                Format::RegistryAuthJson,
                CredentialValueKind::Reference.into(),
            )],
            None,
        )
        .unwrap()
        .with_registry_auth(ds_sdk::RegistryAuthDetails {
            registry_count: 2,
            auth_entries: 1,
            registry_helpers: 1,
            default_helper: true,
            entries: vec![
                ds_sdk::RegistryEntry {
                    auth_entry: true,
                    identity_token: CredentialValueKind::Reference.into(),
                    ..Default::default()
                },
                ds_sdk::RegistryEntry {
                    helper: true,
                    ..Default::default()
                },
            ],
        })
        .unwrap()
        .sample_evidence(0)
        .unwrap(),
    };
    let registry = Page::new(
        registry.capture,
        registry.coverage,
        registry.window,
        registry.items,
    )
    .unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.0);
    let render = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &registry);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    let expanded = click_reference_control(
        &ctx,
        &output,
        "Registry authentication · Selectors 2",
        render,
    );
    for label in [
        "Auth entries 1 · Registry helpers 1",
        "Default credential helper declared",
        "Registry 0",
        "Identity token · credential-value-reference",
        "Registry 1",
        "Registry helper",
    ] {
        assert!(
            expanded
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let mut capture = CaptureAssessment::new(uri).unwrap();
    for item in &page.items {
        capture.record(&item.observation).unwrap();
    }
    let declared = ds_domain::scan_lineage::ScanLineage::decode(include_bytes!(
        "../../../fixtures/scan-lineage-v1.json"
    ))
    .unwrap();
    let assessed = page
        .with_capture_assessment(capture)
        .unwrap()
        .with_workload_references(
            3,
            Some(ds_domain::scan_lineage::ReferenceReceipt {
                sequence: 3,
                declarations: declared.into_references(),
            }),
        )
        .unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_occurrence_format_review(ctx, &assessed);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Entire capture · 0 observed · 0 no match · 4 unassessed",
        "Page · 0 observed · 0 no match · 4 unassessed",
        "Capture assessment limits",
        "Unassessed · Rule version",
        "Through reference sequence 3",
        "2 declarations in capture · Receipt 3",
        "Workload declarations · 2",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Workload declarations · 2"))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, render);
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, render);
    }
    let expanded = ctx.run(backdrop(960.), render);
    for label in ["workload.1.7", "Observed 2023-11-14T22:13:22+00:00"] {
        assert!(
            expanded
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_capture_format_impact() {
    use ds_domain::{
        file_objects::history::{Capture, Position, VerifiedFormatObservation},
        formats::{CredentialValueKind, Format, FormatSnapshot},
        scan_lineage::{ReferenceReceipt, ScanLineage},
        snapshot::Profile,
    };
    use ds_sdk::{
        occurrence_review::capture_impact::{set, Query, Snapshot, Target},
        FormatEvidence, TerraformResources,
    };
    let lineage =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let format = Format::TerraformStateJson;
    let literal = CredentialValueKind::Literal;
    let sample = FormatSnapshot::with_credential_values(
        "2023-11-14T22:13:22Z",
        vec![(format, literal.into())],
        None,
    )
    .unwrap()
    .with_extended_state_read()
    .unwrap()
    .with_terraform_resources(
        TerraformResources::from_resources(vec![Default::default(), literal.into()]).unwrap(),
    )
    .unwrap()
    .sample_evidence(0)
    .unwrap();
    let query = Query::with_labels(
        FormatEvidence::Detected(format),
        Some(FormatEvidence::CredentialValue(literal)),
        "2023-11-14T22:13:23Z",
        None,
    )
    .unwrap()
    .with_profile(Some(Profile::UnprofiledFile));
    let snapshot = Snapshot::new(
        Capture {
            sequence: 4,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: false,
            profile_registry_version: 4,
            candidates: 2,
        },
        query,
        5,
        3,
        Some(ReferenceReceipt {
            sequence: 3,
            declarations: lineage.into_references(),
        }),
        vec![Target {
            position: Position {
                ordinal: 0,
                profile: Profile::UnprofiledFile,
            },
            observation: Some(VerifiedFormatObservation {
                sequence: 5,
                capture: 4,
                ordinal: 0,
                sample,
            }),
        }],
    )
    .unwrap();
    let snapshot = Snapshot::decode(&snapshot.encode().unwrap()).unwrap();
    let report = snapshot.report().unwrap();
    assert_eq!(report.workloads, [7]);
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_capture_format_impact(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    assert!(output.platform_output.commands.is_empty());
    for label in [
        "Verified format impact",
        "Capture 4",
        "terraform-state-json",
        "credential-value-literal",
        "Profile · unprofiled-file",
        "Partial metadata coverage",
        "Through format sequence 5",
        "Through reference sequence 3",
        "1 declared workloads",
        "1 referenced occurrences",
        "occ.00000",
        "Matching Terraform resources · 1",
        "Resource 1",
        "Terraform resources · 1 marked of 2",
        "Active workload references · 1",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let other = Snapshot::new(
        Capture {
            sequence: 8,
            completed_at: "2023-11-14T22:13:21Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 0,
        },
        query,
        5,
        3,
        None,
        Vec::new(),
    )
    .unwrap();
    let mut builder = set::Builder::new(query, 5, 3, true);
    builder.add_capture(snapshot).unwrap();
    builder.add_capture(other).unwrap();
    let set::Output::Snapshot(snapshot) = builder.finish().unwrap() else {
        panic!("expected a snapshot")
    };
    let snapshot = set::SnapshotSet::decode(&snapshot.encode().unwrap()).unwrap();
    let mut view = ds_desktop::CaptureFormatImpactSetView::new(&snapshot).unwrap();
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| view.show(ctx));
    let initial = ctx.run(backdrop(960.), |ctx| view.show(ctx));
    assert!(initial
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Active workload references · 1")));
    let pos = initial
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Capture 8"))
        .unwrap();
    let mut hover = backdrop(960.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| view.show(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| view.show(ctx));
    }
    let selected = ctx.run(backdrop(960.), |ctx| view.show(ctx));
    assert!(selected
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Declaration batch unavailable at this cutoff")));
    assert!(!selected
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "occ.00000")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partition_location_comparison() {
    use ds_sdk::location_comparison::{LocationCohort, LocationCohortDifference, Snapshot};

    let report = Snapshot::new(
        15,
        2,
        0,
        3,
        1,
        LocationCohortDifference {
            earlier: LocationCohort {
                captures: 4,
                partial_captures: 1,
                observations: 1286,
                distinct_locations: 1237,
            },
            later: LocationCohort {
                captures: 5,
                partial_captures: 0,
                observations: 2005,
                distinct_locations: 2000,
            },
            shared_locations: 1200,
            only_observed_earlier: 37,
            only_observed_later: 800,
            absence_is_not_proof: true,
        },
    )
    .unwrap();
    for width in [420., 960.] {
        let ctx = egui::Context::default();
        let render =
            |ctx: &egui::Context| ds_desktop::show_partition_location_comparison(ctx, &report);
        let _ = ctx.run(backdrop(width), render);
        let output = ctx.run(backdrop(width), render);
        assert!(output.platform_output.commands.is_empty());
        for expected in [
            "Location coverage comparison",
            "Through scan 15",
            "Partial metadata coverage",
            "Shared",
            "1,200",
            "Earlier only",
            "37",
            "Later only",
            "800",
            "Incomplete listings",
            "Distinct locations",
            "2,000",
            "A one-sided observation leaves deletion unconfirmed.",
        ] {
            assert!(
                output
                    .shapes
                    .iter()
                    .any(|clip| has_text(&clip.shape, expected)),
                "{expected} at width {width}"
            );
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partition_read_gaps() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::occurrence_review::{
            capture_coverage::CaptureCoverage,
            partition_read_gaps::{Cutoffs, Partition, PlanPage, Snapshot},
            Coverage, ReadGap,
        },
    };
    let snapshot = Snapshot::new(
        PlanPage {
            index: 1,
            pages: 1,
            first_partition: 1,
            total_partitions: 3,
            profile_registry_version: 5,
            complete_directory_listing: true,
        },
        Cutoffs {
            scans: 3,
            observations: 2,
        },
        ReadGap::PrefixOnly,
        None,
        vec![
            Partition::Missing {},
            Partition::ScopeConflict {},
            Partition::Saved {
                coverage: CaptureCoverage {
                    capture: Capture {
                        sequence: 3,
                        completed_at: "2026-03-01T10:00:00Z".into(),
                        complete: true,
                        profile_registry_version: 5,
                        candidates: 2,
                    },
                    coverage: Coverage {
                        observed: 2,
                        ..Coverage::default()
                    },
                    prefix_observed: 1,
                },
                profile_reads: None,
            },
        ],
    )
    .unwrap();
    let snapshot = Snapshot::decode(&snapshot.encode().unwrap()).unwrap();
    let view = std::cell::RefCell::new(ds_desktop::PartitionReadGapsView::new(&snapshot));
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.);
    let render = |ctx: &egui::Context| view.borrow_mut().show(ctx);
    let _ = ctx.run(backdrop(960.), render);
    let initial = ctx.run(backdrop(960.), render);
    let visible = |screen: &egui::FullOutput, text| {
        screen.shapes.iter().any(|clip| has_text(&clip.shape, text))
    };
    for label in [
        "Partition read coverage",
        "Page 1 of 1",
        "Through scan 3 · Through observation 2",
        "Missing 1 · Scope conflicts 1",
        "1 of 3 partitions on this page",
        "Partition 3",
    ] {
        assert!(visible(&initial, label), "{label}");
    }
    assert!(!visible(&initial, "Partition 1"));
    let menu = click_reference_control(&ctx, &initial, "Show Header-only reads", render);
    let missing = click_reference_control(&ctx, &menu, "Missing capture", render);
    assert!(visible(&missing, "Partition 1"));
    assert!(visible(&missing, "Capture missing at this cutoff"));
    assert!(!visible(&missing, "Partition 3"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partition_readiness_profile_filter() {
    use ds_sdk::partition_review::readiness_summary::Summary;

    let summary = Summary::decode(
        br#"{
          "schema_version": 2, "scans_through": 2, "profile_registry_version": 5,
          "complete_directory_listing": true, "listing_skips": {}, "listing_stopped_by": null,
          "profile": null,
          "totals": {
            "partitions":{"complete":2,"partial":0,"missing":0,"conflicts":0},
            "readiness":{"within_read_limit":1,"above_read_limit":1,"untracked":0}
          },
          "profiles": {
            "certificate":{"within_read_limit":0,"above_read_limit":1,"untracked":0},
            "key-material":{"within_read_limit":1,"above_read_limit":0,"untracked":0}
          },
          "pages": [
            {"first_partition":1, "totals":{
                "partitions":{"complete":1,"partial":0,"missing":0,"conflicts":0},
                "readiness":{"within_read_limit":0,"above_read_limit":1,"untracked":0}},
             "profiles":{"certificate":{"within_read_limit":0,"above_read_limit":1,"untracked":0}}},
            {"first_partition":2, "totals":{
                "partitions":{"complete":1,"partial":0,"missing":0,"conflicts":0},
                "readiness":{"within_read_limit":1,"above_read_limit":0,"untracked":0}},
             "profiles":{"key-material":{"within_read_limit":1,"above_read_limit":0,"untracked":0}}}
          ]
        }"#,
    )
    .unwrap();
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.);
    let view = std::cell::RefCell::new(ds_desktop::PartitionReadinessSummaryView::new(&summary));
    let render = |ctx: &egui::Context| view.borrow_mut().show(ctx);
    let _ = ctx.run(backdrop(960.), render);
    let initial = ctx.run(backdrop(960.), render);
    let visible = |screen: &egui::FullOutput, text| {
        screen.shapes.iter().any(|clip| has_text(&clip.shape, text))
    };
    let first = "Page 1 · Partitions 1–1";
    let second = "Page 2 · Partitions 2–2";
    assert!(visible(&initial, first) && visible(&initial, second));
    let menu = click_reference_control(&ctx, &initial, "All filename profiles", render);
    let selected = click_reference_control(&ctx, &menu, "certificate", render);
    assert!(visible(&selected, first) && !visible(&selected, second));
    assert!(visible(
        &selected,
        "certificate · Tracked within limit 0 · Above limit 1 · Version unavailable 0"
    ));
    let filtered = click_reference_control(
        &ctx,
        &selected,
        "Pages with files within read limit",
        render,
    );
    assert!(visible(&filtered, "No matching pages"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partition_credential_survey() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::occurrence_review::{
            capture_coverage::{CaptureCoverage, ReadCoverage},
            partition_credential_survey::Snapshot,
            partition_read_gaps::{Cutoffs, Partition, PlanPage},
            Assessment, Coverage, CredentialSurvey, Observation,
        },
        snapshot::Profile,
    };

    let mut assessment = Assessment::Survey(CredentialSurvey::new(true));
    assessment
        .record(&Observation::AwaitingObservation, true)
        .unwrap();
    assessment.record(&Observation::Untracked, false).unwrap();
    let Assessment::Survey(survey) = assessment else {
        unreachable!();
    };
    let snapshot = Snapshot::new(
        PlanPage {
            index: 1,
            pages: 1,
            first_partition: 1,
            total_partitions: 2,
            profile_registry_version: 5,
            complete_directory_listing: true,
        },
        Cutoffs {
            scans: 2,
            observations: 0,
        },
        Some(Profile::Dotenv),
        vec![
            Partition::Missing {},
            Partition::Saved {
                coverage: CaptureCoverage {
                    capture: Capture {
                        sequence: 2,
                        completed_at: "2026-03-01T10:00:00Z".into(),
                        complete: true,
                        profile_registry_version: 5,
                        candidates: 2,
                    },
                    coverage: Coverage {
                        awaiting_observation: 1,
                        untracked: 1,
                        ..Coverage::default()
                    },
                    prefix_observed: 0,
                },
                profile_reads: Some(ReadCoverage {
                    coverage: Coverage {
                        awaiting_observation: 1,
                        ..Coverage::default()
                    },
                    prefix_observed: 0,
                }),
            },
        ],
        survey,
    )
    .unwrap();
    let view = std::cell::RefCell::new(ds_desktop::PartitionCredentialSurveyView::new(&snapshot));
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.);
    let render = |ctx: &egui::Context| view.borrow_mut().show(ctx);
    let _ = ctx.run(backdrop(960.), render);
    let initial = ctx.run(backdrop(960.), render);
    let visible = |screen: &egui::FullOutput, text| {
        screen.shapes.iter().any(|clip| has_text(&clip.shape, text))
    };
    for label in [
        "Partition credential survey",
        "Through scan 2 · Through observation 0",
        "1 · Unassessed · Awaiting observation",
    ] {
        assert!(visible(&initial, label), "{label}");
    }
    assert!(!visible(
        &initial,
        "1 · Unassessed · File version unavailable"
    ));
    let all = click_reference_control(&ctx, &initial, "All profiles", render);
    assert!(visible(&all, "1 · Unassessed · File version unavailable"));
    let gaps = click_reference_control(&ctx, &all, "Partition coverage gaps · 1", render);
    assert!(visible(&gaps, "Partition 1 · Capture missing"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_partition_review() {
    use ds_domain::{
        coverage::Summary,
        file_objects::{UntrackedReason, VersionTracking},
        ScanReport,
    };
    use ds_sdk::partition_review::{
        HardLinkMembership, OccurrencePage, Partition, PartitionReadiness, PlanPage, Readiness,
        ReadinessClass, ReadinessCounts, SavedOccurrence, SkipReason, Snapshot,
    };
    use ds_sdk::Profile;

    let mut report = ScanReport {
        visited: 4,
        regular_file_visits: 3,
        version_tracking: Some(VersionTracking {
            tracked: 1,
            untracked: [(UntrackedReason::MultipleHardLinks, 2)].into(),
        }),
        ..ScanReport::default()
    };
    report.skip(SkipReason::AccessDenied);
    let snapshot = Snapshot::new(
        PlanPage {
            index: 2,
            pages: 2,
            first_partition: 4,
            total_partitions: 6,
            profile_registry_version: report.profile_registry_version,
            complete_directory_listing: false,
        },
        7,
        [(SkipReason::Symlink, 1)].into(),
        None,
        vec![
            Partition::Saved {
                summary: Summary::from_counted_scan(&report, 3, 0).unwrap(),
            },
            Partition::Missing {},
            Partition::ScopeConflict {},
        ],
    )
    .unwrap()
    .with_readiness(Readiness {
        profile: Some(Profile::Certificate),
        rows: vec![PartitionReadiness {
            partition: 4,
            counts: ReadinessCounts {
                within_read_limit: 1,
                above_read_limit: 0,
                untracked: 2,
            },
            profile_counts: Some(ReadinessCounts {
                untracked: 1,
                ..ReadinessCounts::default()
            }),
        }],
    })
    .unwrap()
    .with_occurrences(OccurrencePage {
        partition: 4,
        class_filter: Some(ReadinessClass::Untracked),
        after: None,
        next_after: None,
        matches_before: 0,
        matching_occurrences: 1,
        version_reasons_recorded: true,
        items: vec![SavedOccurrence {
            ordinal: 1,
            profile: Profile::Certificate,
            readiness: ReadinessClass::Untracked,
            untracked_reason: Some(UntrackedReason::MultipleHardLinks),
            hard_link_group: Some(HardLinkMembership {
                first_ordinal: 1,
                observed_members: 2,
            }),
        }],
    })
    .unwrap();
    let mut view = ds_desktop::PartitionReviewView::new(&snapshot);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| view.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| view.show(ctx));
    for label in [
        "Saved partition coverage",
        "Page 2 of 2",
        "Through scan 7",
        "Partial plan listing",
        "Partition 4",
        "Access denied",
        "Partition 5 · Missing",
        "Partition 6 · Conflict",
        "File read readiness",
        "Tracked within read limit",
        "Above read limit",
        "Version unavailable",
        "Multiple hard links",
        "2 captured links · occ.00001",
        "certificate",
        "Saved occurrences",
        "occ.00001",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

fn check_partition_summary() {
    use ds_sdk::partition_summary::{SkipReason, TreeSummary};
    use ds_sdk::Profile;
    let mut report = TreeSummary::decode(include_bytes!(
        "../../../fixtures/partition-summary-v1.json"
    ))
    .unwrap();
    report.totals.skipped.extend([
        (SkipReason::AccessDenied, 4),
        (SkipReason::PathMissing, 2),
        (SkipReason::ChangedDuringScan, 1),
    ]);
    report.include_filename_profiles();
    report.filename_profiles = Some([(Profile::Keepass, 3), (Profile::UnprofiledFile, 4)].into());
    assert!(report.valid());
    for width in [420., 960.] {
        let ctx = egui::Context::default();
        let mut input = backdrop(width);
        input.screen_rect = Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, 1200.),
        ));
        let _ = ctx.run(input.clone(), |ctx| {
            ds_desktop::show_partition_summary(ctx, &report)
        });
        let output = ctx.run(input, |ctx| {
            ds_desktop::show_partition_summary(ctx, &report)
        });
        assert!(output.platform_output.commands.is_empty());
        for label in [
            "Partitioned discovery",
            "Partial metadata coverage",
            "Discovery stopped · Time limit",
            "Regular file visits",
            "Candidate paths by filename profile",
            "keepass",
            "Unvisited",
            "Initial listing",
            "certificate",
            "Replacement listings",
            "Queued path budget",
            "crypto-material",
            "Partition scans",
            "Entry limit",
            "Access denied",
            "Path missing",
            "Changed during scan",
            "dotenv",
            "No filename profile",
        ] {
            assert!(
                output
                    .shapes
                    .iter()
                    .any(|clip| has_text(&clip.shape, label)),
                "{label} at {width}"
            );
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_capture_coverage() {
    use ds_domain::{
        file_objects::history::Capture,
        formats::occurrence_review::{
            capture_coverage::{CaptureCoverage, ReadCoverage, Snapshot},
            Coverage,
        },
        snapshot::Profile,
    };
    let first = CaptureCoverage {
        capture: Capture {
            sequence: 2,
            completed_at: "2026-03-01T10:00:00Z".into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        coverage: Coverage {
            observed: 3,
            ..Coverage::default()
        },
        prefix_observed: 0,
    };
    let second = CaptureCoverage {
        capture: Capture {
            sequence: 3,
            completed_at: "2026-03-01T11:00:00Z".into(),
            complete: false,
            profile_registry_version: 5,
            candidates: 5,
        },
        coverage: Coverage {
            observed: 2,
            awaiting_observation: 1,
            above_read_limit: 1,
            untracked: 1,
        },
        prefix_observed: 1,
    };
    let snapshot = Snapshot::new(8, vec![first, second]).unwrap();
    let mut view = ds_desktop::CaptureCoverageView::new(&snapshot);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(640.), |ctx| view.show(ctx));
    let initial = ctx.run(backdrop(640.), |ctx| view.show(ctx));
    assert!(initial.platform_output.commands.is_empty());
    for label in [
        "2 captures · 1 with gaps",
        "Through observation 8",
        "Complete metadata coverage",
    ] {
        assert!(
            initial
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = initial
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Gaps only"))
        .unwrap();
    let mut hover = backdrop(640.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| view.show(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(640.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| view.show(ctx));
    }
    let filtered = ctx.run(backdrop(640.), |ctx| view.show(ctx));
    assert!(!filtered
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Capture 2")));
    for label in [
        "Capture 3",
        "Partial metadata coverage",
        "Header-only reads",
        "Awaiting observation",
        "Above read limit",
        "File version unavailable",
    ] {
        assert!(
            filtered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let scoped = snapshot
        .with_profile(
            Profile::Dotenv,
            vec![
                ReadCoverage {
                    coverage: Coverage {
                        observed: 1,
                        ..Coverage::default()
                    },
                    prefix_observed: 0,
                },
                ReadCoverage::default(),
            ],
        )
        .unwrap();
    let mut view = ds_desktop::CaptureCoverageView::new(&scoped);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(900.), |ctx| view.show(ctx));
    let rendered = ctx.run(backdrop(900.), |ctx| view.show(ctx));
    for label in [
        "Profile · dotenv",
        "Selected profile",
        "All profiles",
        "2 captures · 1 with gaps",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let mut local_capture = scoped.captures()[0].clone();
    local_capture.coverage = Coverage {
        awaiting_observation: 1,
        above_read_limit: 1,
        untracked: 1,
        ..Coverage::default()
    };
    let local = Snapshot::new(0, vec![local_capture])
        .unwrap()
        .with_local_metadata()
        .unwrap();
    let mut view = ds_desktop::CaptureCoverageView::new(&local);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(760.), |ctx| view.show(ctx));
    let rendered = ctx.run(backdrop(760.), |ctx| view.show(ctx));
    for label in [
        "Metadata readiness for file reads",
        "Tracked within read limit",
        "Above read limit",
        "File version unavailable",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    for label in [
        "Complete reads",
        "Header-only reads",
        "Awaiting observation",
    ] {
        assert!(
            !rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_capture_impact_comparison() {
    use ds_domain::{
        file_objects::history::{Capture, Position, VerifiedFormatObservation},
        formats::{
            sops_providers::{Provider, Providers},
            Format, FormatSnapshot,
        },
        scan_lineage::{ReferenceReceipt, ScanLineage},
        snapshot::Profile,
    };
    use ds_sdk::{
        occurrence_review::capture_impact::{
            comparison::{Alignment, Comparison, WorkloadPair},
            Query, Snapshot, Target,
        },
        FormatEvidence,
    };

    let lineage =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let declarations: Vec<_> = lineage
        .references()
        .iter()
        .filter(|item| item.workload() == 7)
        .cloned()
        .collect();
    let position = Position {
        ordinal: 0,
        profile: Profile::UnprofiledFile,
    };
    let make = |sequence, completed_at: &str, effective_at, format, observation| {
        Snapshot::new(
            Capture {
                sequence,
                completed_at: completed_at.into(),
                complete: true,
                profile_registry_version: 4,
                candidates: 1,
            },
            Query::new(FormatEvidence::Detected(format), effective_at, None).unwrap(),
            5,
            3,
            Some(ReferenceReceipt {
                sequence,
                declarations: declarations.clone(),
            }),
            vec![Target {
                position,
                observation,
            }],
        )
        .unwrap()
    };
    let observation = VerifiedFormatObservation {
        sequence: 5,
        capture: 1,
        ordinal: 0,
        sample: FormatSnapshot::new("2023-11-14T22:13:22Z", vec![(Format::SqliteHeader, false)])
            .unwrap()
            .sample_evidence(0)
            .unwrap(),
    };
    let comparison = Comparison::new(
        make(
            1,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:23Z",
            Format::SqliteHeader,
            Some(observation),
        ),
        make(
            2,
            "2023-11-14T22:13:22Z",
            "2023-11-14T22:13:24Z",
            Format::SqliteHeader,
            None,
        ),
        Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 7,
            }],
        },
    )
    .unwrap();
    let comparison = Comparison::decode(&comparison.encode().unwrap()).unwrap();
    let report = comparison.report().unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_capture_impact_comparison(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    assert!(output.platform_output.commands.is_empty());
    for label in [
        "Compare capture impact",
        "Earlier capture 1",
        "Later capture 2",
        "sqlite-header",
        "Earlier workload 7 and later workload 7 · Inconclusive evidence",
        "Observation unavailable",
        "workload.1.7",
        "workload.2.7",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let sops = |sequence, completed, effective, provider| {
        let mut providers = Providers::default();
        providers.insert(provider);
        let observation = VerifiedFormatObservation {
            sequence,
            capture: sequence,
            ordinal: 0,
            sample: FormatSnapshot::with_credential_values(
                effective,
                vec![(Format::SopsDocument, Default::default())],
                None,
            )
            .unwrap()
            .with_sops_providers(vec![providers])
            .unwrap()
            .sample_evidence(0)
            .unwrap(),
        };
        make(
            sequence,
            completed,
            effective,
            Format::SopsDocument,
            Some(observation),
        )
    };
    let comparison = Comparison::new(
        sops(
            1,
            "2023-11-14T22:13:21Z",
            "2023-11-14T22:13:23Z",
            Provider::Age,
        ),
        sops(
            2,
            "2023-11-14T22:13:22Z",
            "2023-11-14T22:13:24Z",
            Provider::AwsKms,
        ),
        Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 7,
            }],
        },
    )
    .unwrap();
    let report = comparison.report().unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_capture_impact_comparison(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "SOPS recipient families",
        "sops-age-recipient",
        "sops-aws-kms-recipient",
        "Match recorded earlier only",
        "Match recorded later only",
        "occ.00000",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_capture_comparison_window() {
    use ds_domain::snapshot::Profile;
    use ds_sdk::capture_comparison::{Comparison, Example, Memberships, Page};
    let member = |occurrence: &str, declared_version, event, sequence| {
        Memberships::counted(
            1,
            vec![Example {
                occurrence: occurrence.to_owned(),
                profile: Profile::Dotenv,
                declared_version,
                event,
                sequence,
            }],
        )
        .unwrap()
    };
    for (location, expectation) in [
        (None, "Recorded location comparison unavailable"),
        (Some(true), "Same recorded location"),
        (Some(false), "Different recorded locations"),
    ] {
        let mut page = Page::new([true, false], 1_700_000_000_000_000_000, 4);
        page.items.push(Comparison::new(
            7,
            [member("occ.00003", 8, 1, 2), member("occ.00000", 9, 3, 4)],
            location,
        ));
        let ctx = egui::Context::default();
        let render = |ctx: &egui::Context| ds_desktop::show_capture_comparison(ctx, &page);
        let _ = ctx.run(backdrop(650.), render);
        let rendered = ctx.run(backdrop(650.), render);
        assert!(rendered.platform_output.commands.is_empty());
        for expected in [
            "Identity declarations across captures",
            "First capture · Complete metadata coverage",
            "Second capture · Partial metadata coverage",
            "Effective at 2023-11-14T22:13:20+00:00",
            "Through identity sequence 4",
            "Asset 7 · 1 first / 1 second",
            "occ.00003",
            "occ.00000",
            "Declared version 8",
            "Declared version 9",
            "Event 1 · Sequence 2",
            "Event 3 · Sequence 4",
            "Different declared versions",
            expectation,
        ] {
            assert!(
                rendered
                    .shapes
                    .iter()
                    .any(|clip| has_text(&clip.shape, expected)),
                "{expected}"
            );
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_recorded_ssh_sources(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{graph::ValidationMode, ssh::SshSnapshot};

    let single = &include_bytes!("../../../fixtures/ssh-recorded-snapshot-v5.json")[..];
    let pair = &include_bytes!("../../../fixtures/ssh-recorded-pair-v6.json")[..];
    for (bytes, labels, entry, version) in [
        (
            single,
            ["Capture 17 · 2 of 4 file occurrences", "occ.00000 · Line 2"],
            "entry.01",
            "version.01",
        ),
        (
            pair,
            [
                "Capture 18 · 3 of 3 file occurrences",
                "occ.00002 · No key records",
            ],
            "entry.03",
            "version.02",
        ),
    ] {
        let snapshot = SshSnapshot::decode(bytes).unwrap();
        let graph = snapshot.graph().unwrap();
        let session =
            ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
                .unwrap()
                .with_ssh_comparison(snapshot.comparison());
        let mut explorer = ds_desktop::Explorer::new(session)
            .with_ssh_capture_files(snapshot.sources().cloned().collect());
        let ctx = egui::Context::default();
        let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        for label in labels.into_iter().chain([
            "Recorded SSH files",
            "Partial metadata coverage",
            "occ.00001 · Line 5",
        ]) {
            assert!(
                output
                    .shapes
                    .iter()
                    .any(|clip| has_text(&clip.shape, label)),
                "{label}"
            );
        }
        let pos = output
            .shapes
            .iter()
            .filter_map(|clip| text_position(&clip.shape, entry))
            .max_by(|a, b| a.x.total_cmp(&b.x))
            .unwrap();
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| explorer.show(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        let lineage = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        assert!(!lineage
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, "Recorded SSH files")));
        assert!(lineage
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, version)));
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_recorded_openpgp_sources(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{graph::ValidationMode, openpgp::OpenPgpSnapshot};

    let single = &include_bytes!("../../../fixtures/openpgp-recorded-snapshot-v4.json")[..];
    let paired = &include_bytes!("../../../fixtures/openpgp-recorded-pair-v5.json")[..];
    for (bytes, capture_label, entry, version) in [
        (
            single,
            "Capture 17 · 3 of 4 file occurrences",
            "entry.01",
            "version.01",
        ),
        (
            paired,
            "Capture 18 · 2 of 3 file occurrences",
            "entry.05",
            "version.00",
        ),
    ] {
        let snapshot = OpenPgpSnapshot::decode(bytes).unwrap();
        let graph = snapshot.graph().unwrap();
        let session =
            ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
                .unwrap();
        let mut explorer =
            ds_desktop::Explorer::new(session).with_openpgp_comparison(snapshot.comparison());
        explorer = if let Some(pair) = snapshot.recorded_pair_inventory() {
            explorer.with_openpgp_capture_files(vec![pair.earlier, pair.later])
        } else {
            explorer.with_openpgp_sources(snapshot.recorded_inventory().unwrap())
        };
        let ctx = egui::Context::default();
        let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        let page = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        for label in [
            "Recorded OpenPGP files",
            capture_label,
            "occ.00000 · Keybox",
            "occ.00002 · ASCII armor",
            "Record 0",
            "Packet 3",
            "No key records",
        ] {
            assert!(
                page.shapes.iter().any(|clip| has_text(&clip.shape, label)),
                "{label}"
            );
        }
        let pos = page
            .shapes
            .iter()
            .filter_map(|clip| text_position(&clip.shape, entry))
            .max_by(|a, b| a.x.total_cmp(&b.x))
            .unwrap();
        let mut hover = backdrop(960.);
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| explorer.show(ctx));
        for pressed in [true, false] {
            let mut input = backdrop(960.);
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        let lineage = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
        assert!(!lineage
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, "Recorded OpenPGP files")));
        assert!(lineage
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, version)));
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_openpgp_workload_review(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        graph::{timestamp, ValidationMode},
        scan_lineage::{ReferenceReceipt, ScanLineage},
        snapshot::Snapshot,
    };
    use ds_sdk::{openpgp_workloads::Review, OpenPgpSnapshot};

    let snapshot = OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-recorded-snapshot-v4.json"
    ))
    .unwrap();
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let completed = ns("2026-02-28T00:00:00Z");
    let observed = ns("2026-03-01T00:00:00Z");
    let scan = Snapshot::decode(
        format!(
            r#"{{
                "schema_version":1,
                "summary":{{"schema_version":2,"profile_registry_version":4,"mode":"metadata_summary",
                    "visited":5,"regular_file_visits":4,"unmatched_regular_file_visits":0,
                    "unique_candidates":4,"unprofiled_candidates":0,"skipped":{{"symlink":1}},
                    "complete_within_requested_scope":false,"content_examined":false}},
                "started_ns":{completed},"completed_ns":{completed},
                "profiles":["ssh-public","ssh-public","ssh-public","ssh-public"]
            }}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let declarations = format!(
        r#"[
            {{"workload":7,"occurrence":0,"observed_ns":{observed},"valid_from_ns":{observed}}},
            {{"workload":19,"occurrence":2,"observed_ns":{observed},"valid_from_ns":{observed}}},
            {{"workload":41,"occurrence":3,"observed_ns":{observed},"valid_from_ns":{observed}}}
        ]"#
    );
    let receipt = ReferenceReceipt {
        sequence: 2,
        declarations: ScanLineage::from_reference_bytes(scan, declarations.as_bytes())
            .unwrap()
            .into_references(),
    };
    let review = Review::new(snapshot, None, None, 2, Some(receipt)).unwrap();
    let review = Review::decode(&review.encode().unwrap()).unwrap();
    let graph = review.key_graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer =
        ds_desktop::Explorer::new(session).with_openpgp_workload_review(review.report().unwrap());
    let ctx = egui::Context::default();
    let frame = || {
        let mut input = backdrop(1060.);
        input.screen_rect.as_mut().unwrap().max.y = 900.;
        input
    };
    let _ = ctx.run(frame(), |ctx| explorer.show(ctx));
    let output = ctx.run(frame(), |ctx| explorer.show(ctx));
    let visible = |output: &egui::FullOutput, text| {
        output.shapes.iter().any(|clip| has_text(&clip.shape, text))
    };
    for label in [
        "OpenPGP workload impact",
        "Partial metadata coverage",
        "Through reference sequence 2",
        "occ.00000 · Keybox",
        "occ.00002 · ASCII armor",
        "occ.00003 · Keybox",
        "workload.17.7",
        "workload.17.19",
        "workload.17.41",
        "No key records",
    ] {
        assert!(visible(&output, label), "{label}");
    }
    let click = |explorer: &mut ds_desktop::Explorer<'_>, output: &egui::FullOutput, label| {
        let pos = output
            .shapes
            .iter()
            .filter_map(|clip| text_position(&clip.shape, label))
            .filter(|pos| pos.x > 285.)
            .min_by(|a, b| a.y.total_cmp(&b.y))
            .unwrap_or_else(|| panic!("missing {label}"));
        let mut hover = frame();
        hover.events.push(egui::Event::PointerMoved(pos));
        let _ = ctx.run(hover, |ctx| explorer.show(ctx));
        for pressed in [true, false] {
            let mut input = frame();
            input.events.push(egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            });
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        ctx.run(frame(), |ctx| explorer.show(ctx))
    };
    let menu = click(&mut explorer, &output, "Filter by key");
    let key = click(&mut explorer, &menu, "key.02");
    assert!(visible(&key, "occ.00002 · ASCII armor"));
    assert!(!visible(&key, "occ.00000 · Keybox"));
    assert!(!visible(&key, "occ.00003 · Keybox"));
    assert!(!visible(&key, "workload.17.7"));
    assert!(visible(&key, "workload.17.19"));
    let menu = click(&mut explorer, &key, "Filter by workload");
    let empty = click(&mut explorer, &menu, "Workload 41");
    assert!(visible(&empty, "occ.00003 · Keybox"));
    assert!(visible(&empty, "No key records"));
    assert!(visible(&empty, "workload.17.41"));
    assert!(!visible(&empty, "occ.00002 · ASCII armor"));
    let all = click(&mut explorer, &empty, "Show all files");
    let lineage = click(&mut explorer, &all, "entry.01");
    assert!(!visible(&lineage, "OpenPGP workload impact"));
    assert!(visible(&lineage, "version.01"));
    assert!(lineage.platform_output.commands.is_empty());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_ssh_workload_review(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        graph::ValidationMode,
        scan_lineage::{ReferenceReceipt, ScanLineage},
        ssh::{
            workloads::{Review, ReviewRequest},
            Algorithm, InputKind, KeyObservation, RecordedSshSources, SshFile, SshSnapshot,
        },
    };

    let inventory = SshSnapshot::new(
        "2023-11-14T22:13:23Z",
        InputKind::AuthorizedKeys,
        vec![KeyObservation {
            key: 0,
            algorithm: Algorithm::Ed25519,
            options_present: true,
        }],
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
        files: vec![SshFile {
            ordinal: 0,
            lines: vec![2],
        }],
    })
    .unwrap();
    let receipt = ReferenceReceipt {
        sequence: 3,
        declarations: ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json"))
            .unwrap()
            .into_references(),
    };
    let request = ReviewRequest::new(None, None, Some(3)).unwrap();
    let review = Review::new(inventory, &request, 3, Some(receipt)).unwrap();
    let review = Review::decode(&review.encode().unwrap()).unwrap();
    let graph = review.key_graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer =
        ds_desktop::Explorer::new(session).with_ssh_workload_review(review.report().unwrap());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    for label in [
        "SSH workload impact",
        "Through reference sequence 3",
        "occ.00000",
        "Line 2",
        "workload.17.7",
        "1 not yet effective",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let pos = output
        .shapes
        .iter()
        .filter_map(|clip| text_position(&clip.shape, "entry.00"))
        .find(|pos| pos.x > 285.)
        .unwrap();
    let mut hover = backdrop(1060.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| explorer.show(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(1060.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let lineage = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    assert!(lineage
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "version.00")));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_openpgp_workload_comparison(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        graph::{timestamp, ValidationMode},
        openpgp::{Algorithm, Encoding, KeyboxCoverage, PacketObservation, Role},
        scan_lineage::{ReferenceReceipt, ScanLineage},
    };
    use ds_sdk::{
        openpgp_workloads::{
            comparison::{Alignment, Comparison, WorkloadPair},
            Review,
        },
        OpenPgpSnapshot,
    };

    let packets = OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-recorded-pair-v5.json"
    ))
    .unwrap();
    let earlier = OpenPgpSnapshot::decode(include_bytes!(
        "../../../fixtures/openpgp-recorded-snapshot-v4.json"
    ))
    .unwrap();
    let observed = "2026-03-02T00:00:00Z";
    let binary = OpenPgpSnapshot::new(
        observed,
        Encoding::Binary,
        vec![
            PacketObservation {
                key: 0,
                blob: None,
                packet: 0,
                role: Role::Primary,
                version: 4,
                algorithm: Algorithm::Rsa,
                created_unix_seconds: 1_700_000_000,
            },
            PacketObservation {
                key: 1,
                blob: None,
                packet: 1,
                role: Role::Primary,
                version: 6,
                algorithm: Algorithm::Ed25519,
                created_unix_seconds: 1_700_001_111,
            },
        ],
        None,
    )
    .unwrap();
    let empty = OpenPgpSnapshot::new(
        observed,
        Encoding::Keybox,
        Vec::new(),
        Some(KeyboxCoverage {
            openpgp_blobs: 0,
            skipped_deleted_blobs: 0,
            skipped_x509_blobs: 0,
        }),
    )
    .unwrap();
    let later = OpenPgpSnapshot::from_recorded_files(
        Capture {
            sequence: 18,
            completed_at: "2026-03-01T18:00:00Z".into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 3,
        },
        observed,
        [(0, binary, vec![0, 1]), (1, empty, Vec::new())],
    )
    .unwrap();
    let fixture =
        ScanLineage::decode(include_bytes!("../../../fixtures/scan-lineage-v1.json")).unwrap();
    let review = |inventory, at, workload, sequence| {
        let ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
        let declarations = format!(
            r#"[{{"workload":{workload},"occurrence":0,"observed_ns":{ns},"valid_from_ns":{ns}}}]"#
        );
        let receipt = ReferenceReceipt {
            sequence,
            declarations: ScanLineage::from_reference_bytes(
                fixture.scan().clone(),
                declarations.as_bytes(),
            )
            .unwrap()
            .into_references(),
        };
        Review::new(inventory, None, None, sequence, Some(receipt)).unwrap()
    };
    let comparison = Comparison::new(
        packets,
        review(earlier, "2026-03-01T00:00:00Z", 7, 3),
        review(later, observed, 19, 4),
        Alignment {
            workloads: vec![WorkloadPair {
                earlier: 7,
                later: 19,
            }],
        },
    )
    .unwrap();
    let comparison = Comparison::decode(&comparison.encode().unwrap()).unwrap();
    let graph = comparison.key_graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap();
    let mut explorer = ds_desktop::Explorer::new(session)
        .with_openpgp_workload_comparison(comparison.report().unwrap());
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    for label in [
        "Compare OpenPGP workloads",
        "Earlier capture 17",
        "Later capture 18",
        "Workload 7 paired with 19 · Compared file evidence",
        "Recorded in both selections",
        "Recorded earlier only",
        "Recorded later only",
        "occ.00000 · Keybox",
        "occ.00000 · Binary",
        "workload.17.7",
        "workload.18.19",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let pos = output
        .shapes
        .iter()
        .filter_map(|clip| text_position(&clip.shape, "entry.05"))
        .max_by(|a, b| a.x.total_cmp(&b.x))
        .unwrap();
    let mut hover = backdrop(1060.);
    hover.events.push(egui::Event::PointerMoved(pos));
    let _ = ctx.run(hover, |ctx| explorer.show(ctx));
    for pressed in [true, false] {
        let mut input = backdrop(1060.);
        input.events.push(egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let lineage = ctx.run(backdrop(1060.), |ctx| explorer.show(ctx));
    assert!(!lineage
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "Compare OpenPGP workloads")));
    assert!(lineage
        .shapes
        .iter()
        .any(|clip| has_text(&clip.shape, "version.00")));
    assert!(lineage.platform_output.commands.is_empty());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn backdrop(width: f32) -> egui::RawInput {
    egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(
            egui::Pos2::ZERO,
            egui::vec2(width, 640.),
        )),
        ..Default::default()
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_kubernetes_inherited_pull(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        formats::lineage::RecordedFormatSources,
        graph::ValidationMode::Synthetic,
        kubernetes::{
            Id, ImagePullAssignment, Location, ObjectSources, Secret, Selector, ServiceAccountPull,
            ServiceAccountPulls, ServiceAccountSelection, Snapshot, Workload, WorkloadKind,
        },
    };
    const AT: &str = "2026-03-01T00:00:00Z";
    let one = Id::new(1).unwrap();
    let snapshot = Snapshot::new(
        AT,
        1,
        vec![Secret {
            scope: one,
            name: one,
            keys: 1,
        }],
        vec![Workload {
            scope: one,
            kind: WorkloadKind::PodSpec,
            selectors: vec![
                Selector {
                    secret: one,
                    key: 1,
                    location: Location::SecretVolumeSubPath,
                    optional: false,
                },
                Selector {
                    secret: one,
                    key: 0,
                    location: Location::ProjectedVolumeSubPathExpression,
                    optional: false,
                },
            ],
        }],
    )
    .unwrap()
    .with_recorded_sources(RecordedFormatSources {
        capture: Capture {
            sequence: 14,
            completed_at: AT.into(),
            complete: true,
            profile_registry_version: 5,
            candidates: 3,
        },
        ordinals: vec![0, 1, 2],
    })
    .unwrap()
    .with_object_sources(ObjectSources {
        secrets: vec![0],
        workloads: vec![2],
    })
    .unwrap()
    .with_service_account_pulls(ServiceAccountPulls {
        accounts: vec![ServiceAccountPull {
            scope: one,
            file: 1,
            secrets: vec![one],
        }],
        assignments: vec![ImagePullAssignment {
            workload: one,
            account: one,
            selection: ServiceAccountSelection::Defaulted,
        }],
    })
    .unwrap();
    let inspection = ds_sdk::kubernetes::inspect(&snapshot).unwrap();
    let session =
        ds_sdk::Session::bind(guard, &inspection.graph, "domain.synthetic", Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_kubernetes(inspection.findings);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "Image pull via ServiceAccount",
        "Default ServiceAccount 1 · occ.00001",
        "Secret occ.00000",
        "Secret volume subpath",
        "Projected volume subpath expression",
        "Mount path unresolved",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_kubernetes_registry_evidence(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        file_objects::history::Capture,
        formats::{lineage::RecordedFormatSources, CredentialValueKind},
        graph::ValidationMode::Synthetic,
        kubernetes::{
            comparison::{Comparison, Pair, ScopeAlignment, SecretAlignment},
            Id, ObjectSources, RegistryCredential, RegistryEvidence, RegistrySecretKind, Snapshot,
        },
    };
    let make_snapshot = |date: &str, sequence, entries| {
        let fixture = include_str!("../../../fixtures/kubernetes-snapshot-v1.json")
            .replace("2026-03-01T00:00:00Z", date);
        Snapshot::decode(fixture.as_bytes())
            .unwrap()
            .with_recorded_sources(RecordedFormatSources {
                capture: Capture {
                    sequence,
                    completed_at: date.into(),
                    complete: true,
                    profile_registry_version: 5,
                    candidates: 2,
                },
                ordinals: vec![0, 1],
            })
            .unwrap()
            .with_object_sources(ObjectSources {
                secrets: vec![0, 0, 0],
                workloads: vec![1, 1],
            })
            .unwrap()
            .with_registry_credentials(vec![RegistryCredential {
                secret: Id::new(3).unwrap(),
                kind: RegistrySecretKind::DockerConfigJson,
                evidence: RegistryEvidence::Observed {
                    entries,
                    credential_value_kinds: CredentialValueKind::Literal.into(),
                },
            }])
            .unwrap()
    };
    let snapshot = make_snapshot("2026-03-01T00:00:00Z", 12, 1);
    let inspection = ds_sdk::kubernetes::inspect(&snapshot).unwrap();
    assert_eq!(
        inspection.findings.registry_secrets[0].image_pull_workloads,
        ["workload.2"]
    );
    let session =
        ds_sdk::Session::bind(guard, &inspection.graph, "domain.synthetic", Synthetic).unwrap();
    let mut explorer = ds_desktop::Explorer::new(session).with_kubernetes(inspection.findings);
    let ctx = egui::Context::default();
    let _ = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let initial = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    let pos = initial
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "Registry credentials"))
        .unwrap();
    for pressed in [true, false] {
        let mut input = backdrop(960.);
        input.events = vec![
            egui::Event::PointerMoved(pos),
            egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            },
        ];
        let _ = ctx.run(input, |ctx| explorer.show(ctx));
    }
    let output = ctx.run(backdrop(960.), |ctx| explorer.show(ctx));
    for label in [
        "Docker config JSON",
        "occ.00000",
        "Registry entries · 1",
        "Literal-shaped field",
        "workload.2",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }

    let same = |value| {
        let id = Id::new(value).unwrap();
        Pair {
            earlier: id,
            later: id,
        }
    };
    let comparison = Comparison::new(
        "2026-03-03T00:00:00Z",
        snapshot,
        make_snapshot("2026-03-02T00:00:00Z", 13, 2),
        vec![ScopeAlignment {
            scope: same(3),
            secrets: vec![SecretAlignment {
                name: same(1),
                keys: Vec::new(),
            }],
        }],
        vec![same(2)],
    )
    .unwrap();
    let [earlier, later] = comparison
        .endpoints()
        .map(|snapshot| ds_sdk::kubernetes::inspect(snapshot).unwrap());
    let before =
        ds_sdk::Session::bind(guard, &earlier.graph, "domain.synthetic", Synthetic).unwrap();
    let after = ds_sdk::Session::bind(guard, &later.graph, "domain.synthetic", Synthetic).unwrap();
    let view = std::cell::RefCell::new(ds_desktop::KubernetesComparison::new(
        ds_sdk::kubernetes::comparison::compare(&comparison).unwrap(),
        [
            ds_desktop::Explorer::new(before).with_kubernetes(earlier.findings),
            ds_desktop::Explorer::new(after).with_kubernetes(later.findings),
        ],
    ));
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| view.borrow_mut().show_window(ctx);
    let _ = ctx.run(backdrop(960.), render);
    let initial = ctx.run(backdrop(960.), render);
    let expanded = click_reference_control(&ctx, &initial, "Registry credential changes", render);
    for label in [
        "Registry evidence changed",
        "Registry entries · 1",
        "Registry entries · 2",
        "Matched image-pull workload",
    ] {
        assert!(
            expanded
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_kubernetes_tls_changes(
    guard: &ds_isolation::OfflineGuard,
    later: &ds_domain::kubernetes::Snapshot,
) {
    use ds_domain::{
        graph::ValidationMode::Synthetic,
        kubernetes::{
            comparison::{CertificateMatches, Comparison, Pair, ScopeAlignment, SecretAlignment},
            Id, ObjectSources, Secret, Snapshot, TlsCertificates,
        },
        snapshot::DOMAIN,
    };
    const BEFORE: &str = "2026-02-01T00:00:00Z";
    let one = Id::new(1).unwrap();
    let mut sources = later.recorded_sources().unwrap().clone();
    sources.capture.sequence -= 1;
    sources.capture.completed_at = BEFORE.into();
    sources.ordinals = vec![0];
    let earlier = Snapshot::new(
        BEFORE,
        0,
        vec![Secret {
            scope: one,
            name: one,
            keys: 2,
        }],
        Vec::new(),
    )
    .unwrap()
    .with_recorded_sources(sources)
    .unwrap()
    .with_object_sources(ObjectSources {
        secrets: vec![0],
        workloads: Vec::new(),
    })
    .unwrap()
    .with_tls_certificates(vec![TlsCertificates {
        certificate_key: None,
        secret: one,
        evidence: later.tls_certificates()[0].evidence.clone(),
    }])
    .unwrap();
    let same = Pair {
        earlier: one,
        later: one,
    };
    let comparison = Comparison::new(
        "2026-03-02T00:00:00Z",
        earlier,
        Snapshot::decode(&later.encode().unwrap()).unwrap(),
        vec![ScopeAlignment {
            scope: same,
            secrets: vec![SecretAlignment {
                name: same,
                keys: Vec::new(),
            }],
        }],
        Vec::new(),
    )
    .unwrap()
    .with_tls_certificate_matches(vec![CertificateMatches {
        secret: same,
        identical: vec![same],
    }])
    .unwrap();
    let [earlier, later] = comparison
        .endpoints()
        .map(|snapshot| ds_sdk::kubernetes::inspect(snapshot).unwrap());
    let before_session = ds_sdk::Session::bind(guard, &earlier.graph, DOMAIN, Synthetic).unwrap();
    let after_session = ds_sdk::Session::bind(guard, &later.graph, DOMAIN, Synthetic).unwrap();
    let mut view = ds_desktop::KubernetesComparison::new(
        ds_sdk::kubernetes::comparison::compare(&comparison).unwrap(),
        [
            ds_desktop::Explorer::new(before_session).with_kubernetes(earlier.findings),
            ds_desktop::Explorer::new(after_session).with_kubernetes(later.findings),
        ],
    );
    let ctx = egui::Context::default();
    ctx.style_mut(|style| style.animation_time = 0.);
    let _ = ctx.run(backdrop(650.), |ctx| view.show_window(ctx));
    let rendered = ctx.run(backdrop(650.), |ctx| view.show_window(ctx));
    let pos = rendered
        .shapes
        .iter()
        .find_map(|clip| text_position(&clip.shape, "TLS evidence changes"))
        .unwrap();
    let click = |view: &mut ds_desktop::KubernetesComparison<'_>, pos| {
        for pressed in [true, false] {
            let mut input = backdrop(650.);
            input.events = vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ];
            let _ = ctx.run(input, |ctx| view.show_window(ctx));
        }
    };
    click(&mut view, pos);
    let rendered = ctx.run(backdrop(650.), |ctx| view.show_window(ctx));
    for label in [
        "Observed validity windows changed",
        "Exact certificate match",
        "TLS Secret pairs 1 · Exact certificate matches 1",
        "Within validity window · 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z",
        "Expired · 2026-01-01T00:00:00Z to 2026-02-01T00:00:00Z",
        "Ingress occ.00002",
    ] {
        assert!(
            rendered
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
    let later_certificate = rendered
        .shapes
        .iter()
        .rev()
        .find_map(|clip| text_position(&clip.shape, "certificate.1.1"))
        .unwrap();
    click(&mut view, later_certificate);
    let impact = ctx.run(backdrop(650.), |ctx| view.show_window(ctx));
    for label in [
        "Potential impact across all recorded evidence",
        "workload.1",
    ] {
        assert!(
            impact
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_format_evidence_refinement(guard: &ds_isolation::OfflineGuard) {
    use ds_domain::{
        formats::{CredentialValueKind, Format, FormatSnapshot},
        graph::ValidationMode,
    };
    const WIDTH: f32 = 650.;
    let snapshot = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (
                Format::CargoRegistryCredentials,
                CredentialValueKind::Literal.into(),
            ),
            (
                Format::CargoRegistryCredentials,
                CredentialValueKind::Empty.into(),
            ),
            (Format::JsonObject, CredentialValueKind::Literal.into()),
        ],
        None,
    )
    .unwrap();
    let graph = snapshot.graph().unwrap();
    let session =
        ds_sdk::Session::bind(guard, &graph, "domain.synthetic", ValidationMode::Synthetic)
            .unwrap()
            .with_format_snapshot(&snapshot);
    let mut explorer = ds_desktop::Explorer::new(session);
    let ctx = egui::Context::default();
    let rendered = ctx.run(backdrop(WIDTH), |ctx| explorer.show(ctx));
    let click = |explorer: &mut ds_desktop::Explorer<'_>, output: &egui::FullOutput, label| {
        let position = output
            .shapes
            .iter()
            .find_map(|clip| text_position(&clip.shape, label))
            .unwrap_or_else(|| panic!("missing {label}"));
        for pressed in [true, false] {
            let mut input = backdrop(WIDTH);
            input.events = vec![
                egui::Event::PointerMoved(position),
                egui::Event::PointerButton {
                    pos: position,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ];
            let _ = ctx.run(input, |ctx| explorer.show(ctx));
        }
        ctx.run(backdrop(WIDTH), |ctx| explorer.show(ctx))
    };
    let contains = |output: &egui::FullOutput, label| {
        output
            .shapes
            .iter()
            .any(|clip| has_text(&clip.shape, label))
    };
    let formats = click(&mut explorer, &rendered, "cargo-registry-credentials");
    assert!(contains(&formats, "sample.00") && contains(&formats, "sample.01"));
    assert!(!contains(&formats, "sample.02"));

    let options = click(&mut explorer, &formats, "Filter by credential evidence");
    let narrowed = click(&mut explorer, &options, "credential-value-literal");
    assert!(contains(&narrowed, "sample.00"));
    assert!(!contains(&narrowed, "sample.01") && !contains(&narrowed, "sample.02"));

    let options = click(&mut explorer, &narrowed, "credential-value-literal");
    let formats = click(&mut explorer, &options, "Any sample");
    assert!(contains(&formats, "sample.00") && contains(&formats, "sample.01"));
    let unfiltered = click(&mut explorer, &formats, "Clear filter");
    assert!(contains(&unfiltered, "sample.02"));
    assert!(!contains(&unfiltered, "Filter by credential evidence"));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn check_recorded_reuse() {
    use ds_domain::credential_reuse::{
        CredentialKind, RecordedCapture, RecordedOrigins, ReuseSnapshot,
    };

    let snapshot = ReuseSnapshot::recorded(
        "2026-03-03T00:00:00Z",
        ["2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"],
        RecordedOrigins {
            earlier: RecordedCapture {
                sequence: 4,
                candidates: 18,
                ordinals: vec![17],
            },
            later: RecordedCapture {
                sequence: 9,
                candidates: 29,
                ordinals: vec![28],
            },
        },
        &[CredentialKind::Token; 2],
        &[0, 0],
    )
    .unwrap();
    let sealed = ReuseSnapshot::decode_stored(&snapshot.encode().unwrap()).unwrap();
    let report = sealed.recorded_report().unwrap();
    let ctx = egui::Context::default();
    let render = |ctx: &egui::Context| ds_desktop::show_recorded_reuse(ctx, &report);
    let _ = ctx.run(backdrop(960.), render);
    let output = ctx.run(backdrop(960.), render);
    for label in [
        "Recorded credential reuse",
        "Earlier capture 4 · 1 selected",
        "Later capture 9 · 1 selected",
        "occ.00017 → occ.00028",
        "token",
    ] {
        assert!(
            output
                .shapes
                .iter()
                .any(|clip| has_text(&clip.shape, label)),
            "{label}"
        );
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn has_text(shape: &egui::Shape, expected: &str) -> bool {
    text_position(shape, expected).is_some()
}
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn text_position(shape: &egui::Shape, expected: &str) -> Option<egui::Pos2> {
    match shape {
        egui::Shape::Text(text) if text.galley.job.text == expected => {
            Some(text.pos + text.galley.size() / 2.)
        }
        egui::Shape::Vec(shapes) => shapes
            .iter()
            .find_map(|shape| text_position(shape, expected)),
        _ => None,
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
