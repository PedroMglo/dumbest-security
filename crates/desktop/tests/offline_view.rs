#![forbid(unsafe_code)]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::graph::{decode, ValidationMode::Synthetic};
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
    let ctx = egui::Context::default();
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
        for view in [View::Overview, View::Lineage, View::Impact, View::Review] {
            explorer.set_view(view);
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960., 640.),
                    )),
                    ..Default::default()
                },
                |ctx| explorer.show(ctx),
            );
            assert!(output.platform_output.commands.is_empty());
            assert!(!ctx
                .tessellate(output.shapes, output.pixels_per_point)
                .is_empty());
        }
    }
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
