use ds_domain::{
    file_objects::history::Capture,
    formats::{
        lineage::{
            ssh_config_files::{FileDeclaration, FileRole, Scope, ScopeKind, SshConfigFiles},
            FileReference, FormatLineage, RecordedFormatSources,
        },
        Format, FormatSnapshot,
    },
    scan_lineage::ScanLineage,
    snapshot::Snapshot,
    ssh::{
        Algorithm, HostEvidence, HostRole, KeyObservation, RecordedSshSources, SshFile, SshSnapshot,
    },
};
use serde_json::json;

pub(super) fn records() -> ([Snapshot; 2], [FormatLineage; 2], SshSnapshot) {
    let earlier = ScanLineage::decode(include_bytes!("../../../../fixtures/scan-lineage-v1.json"))
        .unwrap()
        .scan()
        .clone();
    let mut later = serde_json::to_value(&earlier).unwrap();
    later["started_ns"] = json!(1_700_000_010_000_000_000i64);
    later["completed_ns"] = json!(1_700_000_011_000_000_000i64);
    let later = Snapshot::decode(&serde_json::to_vec(&later).unwrap()).unwrap();
    let captures = [(17, "2023-11-14T22:13:21Z"), (19, "2023-11-14T22:13:31Z")].map(
        |(sequence, completed_at)| Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: true,
            profile_registry_version: 2,
            candidates: 2,
        },
    );
    let times = ["2023-11-14T22:13:23Z", "2023-11-14T22:13:33Z"];
    let ordinals = [[1, 0], [0, 1]];
    let configurations = [0, 1].map(|index| {
        let format = FormatSnapshot::with_credential_values(
            times[index],
            vec![
                (Format::SshClientConfig, Default::default()),
                (Format::SshKnownHosts, Default::default()),
            ],
            None,
        )
        .unwrap();
        FormatLineage::from_ssh_config_files(
            format,
            SshConfigFiles {
                scopes: vec![
                    Scope {
                        kind: ScopeKind::Global,
                        files: vec![],
                        deferred_includes: 0,
                    },
                    Scope {
                        kind: [ScopeKind::Host, ScopeKind::Match][index],
                        files: vec![FileDeclaration {
                            role: [FileRole::UserKnownHosts, FileRole::GlobalKnownHosts][index],
                            file: FileReference::Selected { occurrence: 1 },
                        }],
                        deferred_includes: 0,
                    },
                ],
            },
        )
        .unwrap()
        .with_recorded_sources(RecordedFormatSources {
            capture: captures[index].clone(),
            ordinals: ordinals[index].to_vec(),
        })
        .unwrap()
    });
    let key = KeyObservation {
        key: 0,
        algorithm: Algorithm::Ed25519,
        options_present: false,
    };
    let pair = SshSnapshot::known_hosts_between(
        "2023-11-14T22:13:34Z",
        times.map(|at| (at, vec![key])),
        vec![
            HostEvidence(HostRole::Key, false),
            HostEvidence(HostRole::Revoked, true),
        ],
    )
    .unwrap()
    .with_recorded_captures([0, 1].map(|index| RecordedSshSources {
        capture: captures[index].clone(),
        files: vec![SshFile {
            ordinal: ordinals[index][1],
            lines: vec![index as u16 + 1],
        }],
    }))
    .unwrap();
    ([earlier, later], configurations, pair)
}
