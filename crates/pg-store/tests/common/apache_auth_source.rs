use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            apache_auth_files::{ApacheAuthFiles, Declaration, Scope},
            transfer::Source,
            FileReference, FormatLineage, RecordedFormatSources,
        },
        CredentialValueKind, Format, FormatSnapshot,
    },
    scan_lineage::ScanLineage,
};

pub fn source(scan_run: u32) -> Source {
    let scan = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .scan()
        .clone();
    let lineage = FormatLineage::from_apache_auth_files(
        FormatSnapshot::with_credential_values(
            "2023-11-14T22:13:23Z",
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
            declarations: [Scope::Directory, Scope::Conditional]
                .into_iter()
                .map(|scope| Declaration {
                    scope,
                    file: FileReference::Selected { occurrence: 1 },
                })
                .collect(),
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
    Source::new(scan_run, scan, lineage).unwrap()
}
