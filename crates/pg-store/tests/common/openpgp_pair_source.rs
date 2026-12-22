use ds_domain::{
    formats::{
        lineage::{
            gnupg_files::{Declaration, FileRole, GnuPgFiles},
            FileReference, FormatLineage, RecordedFormatSources,
        },
        CredentialValueKind, Format, FormatSnapshot,
    },
    graph::timestamp,
    openpgp::OpenPgpSnapshot,
    snapshot::Snapshot,
};
use serde_json::json;

pub(super) fn records() -> ([Snapshot; 2], [FormatLineage; 2], OpenPgpSnapshot) {
    let pair = OpenPgpSnapshot::decode(include_bytes!(
        "../../../../fixtures/openpgp-recorded-pair-v5.json"
    ))
    .unwrap();
    let inventories = pair.recorded_pair_inventory().unwrap();
    let observations = [
        (inventories.earlier, Format::GnuPgKeyboxHeader, [1, 0]),
        (inventories.later, Format::OpenPgpPublicKeyHeader, [2, 0]),
    ];
    let scans = observations.each_ref().map(|(inventory, _, _)| {
        let capture = &inventory.capture;
        let completed = timestamp(&capture.completed_at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let skipped = if capture.complete {
            json!({})
        } else {
            json!({"symlink":1})
        };
        let scan = json!({
            "schema_version":1,
            "summary":{
                "schema_version":2,
                "profile_registry_version":capture.profile_registry_version,
                "mode":"metadata_summary",
                "visited":capture.candidates + u32::from(!capture.complete),
                "regular_file_visits":capture.candidates,
                "unmatched_regular_file_visits":0,
                "unique_candidates":capture.candidates,
                "unprofiled_candidates":0,
                "skipped":skipped,
                "complete_within_requested_scope":capture.complete,
                "content_examined":false
            },
            "started_ns":completed,
            "completed_ns":completed,
            "profiles":vec!["ssh-public"; capture.candidates as usize]
        });
        Snapshot::decode(&serde_json::to_vec(&scan).unwrap()).unwrap()
    });
    let configurations = observations.map(|(inventory, encoding, ordinals)| {
        let format = FormatSnapshot::with_credential_values(
            &inventory.observed_at,
            vec![
                (Format::GnuPgConfig, CredentialValueKind::Reference.into()),
                (encoding, Default::default()),
            ],
            None,
        )
        .unwrap();
        FormatLineage::from_gnupg_files(
            format,
            GnuPgFiles {
                no_keyring: false,
                no_default_keyring: true,
                declarations: vec![Declaration {
                    role: FileRole::Keyring,
                    file: FileReference::Selected { occurrence: 1 },
                }],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: inventory.capture,
            ordinals: ordinals.to_vec(),
        })
        .unwrap()
    });
    (scans, configurations, pair)
}
