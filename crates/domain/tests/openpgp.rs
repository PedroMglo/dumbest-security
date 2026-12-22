use ds_domain::{
    graph::{Node, Relation},
    openpgp::{
        Algorithm, BindingObservation, Encoding, KeyboxCoverage, OpenPgpSnapshot,
        PacketObservation, Role, MAX_KEYS, MAX_SNAPSHOT_BYTES,
    },
};
use serde_json::{json, Value};

const KEYBOX: &[u8] = include_bytes!("../../../fixtures/openpgp-snapshot-v1.json");

#[test]
fn recorded_openpgp_replays_exact_file_positions_and_rejects_inconsistent_groups() {
    let bytes = include_bytes!("../../../fixtures/openpgp-recorded-snapshot-v4.json");
    let report = OpenPgpSnapshot::decode(bytes).unwrap();
    let canonical = report.encode().unwrap();
    assert_eq!(OpenPgpSnapshot::decode_stored(&canonical), Some(report));
    let report = OpenPgpSnapshot::decode(&canonical).unwrap();
    let graph = report.graph().unwrap();
    assert!(
        matches!(graph.node("entry.01"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.17.occ.00000.blob.00.packet.03")
    );
    assert!(
        matches!(graph.node("entry.04"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.17.occ.00002.packet.04")
    );
    assert_eq!(graph.graph().relationships.len(), 1);
    assert_eq!(graph.graph().relationships[0].relation, Relation::SignedBy);
    let inventory = report.recorded_inventory().unwrap();
    assert_eq!(inventory.distinct_public_keys, 3);
    assert_eq!(
        inventory.files[0].inventory.entries[1].asset,
        inventory.files[1].inventory.entries[2].asset
    );
    assert!(inventory.files[2].inventory.entries.is_empty());

    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/capture/sequence", json!(0)),
        ("/capture/completed_at", json!("2026-03-02T00:00:00Z")),
        ("/files/1/ordinal", json!(0)),
        ("/files/1/ordinal", json!(4)),
        (
            "/files/1/inventory/observed_at",
            json!("2026-03-02T00:00:00Z"),
        ),
        ("/files/1/groups", json!([3, 0, 1])),
        ("/files/1/groups", json!([2, 0, 0])),
        ("/files/1/groups", json!([2, 1, 0])),
        ("/files/1/groups", json!([2, 0])),
        ("/files/0/inventory/bindings/0/1", json!(2)),
        ("/files/2/groups", json!([0])),
    ] {
        let mut candidate = fixture.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut candidate = fixture;
    candidate["files"][0]["path"] = json!("SYNTHETIC-CANARY");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none());
}

#[test]
fn recorded_openpgp_pair_validates_capture_order_and_cross_capture_groups() {
    let bytes = include_bytes!("../../../fixtures/openpgp-recorded-pair-v5.json");
    let pair = OpenPgpSnapshot::decode(bytes).unwrap();
    let canonical = pair.encode().unwrap();
    assert_eq!(OpenPgpSnapshot::decode_stored(&canonical), Some(pair));
    let pair = OpenPgpSnapshot::decode(&canonical).unwrap();
    let view = pair.comparison().unwrap();
    assert_eq!(view.both, ["key.00"]);
    assert_eq!(view.earlier_only, ["key.01", "key.02"]);
    assert_eq!(view.later_only, ["key.03"]);
    let graph = pair.graph().unwrap();
    assert_eq!(graph.graph().scan_runs.len(), 2);
    assert_eq!(graph.graph().relationships.len(), 1);
    assert!(
        matches!(graph.node("entry.05"), Some(Node::Occurrence { locator_id, version_id: Some(version), .. }) if locator_id == "capture.18.occ.00000.packet.00" && version == "version.00")
    );
    let inventory = pair.recorded_pair_inventory().unwrap();
    assert_eq!(inventory.distinct_public_keys, 4);
    assert!(inventory.later.files[1].inventory.entries.is_empty());

    let fixture: Value = serde_json::from_slice(bytes).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(4)),
        ("/compared_at", json!("2026-03-01T00:00:00Z")),
        ("/later/capture/sequence", json!(17)),
        ("/later/capture/completed_at", json!("2026-02-28T00:00:00Z")),
        ("/later/observed_at", json!("2026-03-01T00:00:00Z")),
        ("/later/files/0/entries/0/6", json!(1700000001)),
        ("/later/files/1/ordinal", json!(0)),
        ("/matches", json!([[0, 0], [1, 0]])),
        ("/matches", json!([[0, 1]])),
        ("/matches", json!([[3, 0]])),
    ] {
        let mut candidate = fixture.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut candidate = fixture;
    candidate["later"]["files"][0]["path"] = json!("SYNTHETIC-CANARY");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none());
}

#[test]
fn recorded_openpgp_bounds_the_entire_batch() {
    use ds_domain::{
        file_objects::history::Capture,
        openpgp::{recorded_sizes_fit, MAX_INPUT_BYTES, MAX_RECORDED_FILES},
    };

    let capture = Capture {
        sequence: 1,
        completed_at: "2026-03-01T00:00:00Z".into(),
        complete: true,
        profile_registry_version: 4,
        candidates: 18,
    };
    let recorded = |at: &'static str, last_key_count| {
        (0..MAX_RECORDED_FILES).map(move |file| {
            let count = if file == MAX_RECORDED_FILES - 1 {
                last_key_count
            } else {
                4
            };
            let entries = (0..count)
                .map(|key| PacketObservation {
                    key,
                    blob: None,
                    packet: key,
                    role: Role::Primary,
                    version: 6,
                    algorithm: Algorithm::Ed25519,
                    created_unix_seconds: 1700000000,
                })
                .collect();
            let individual = OpenPgpSnapshot::new(at, Encoding::Binary, entries, None).unwrap();
            let start = (4 * file) as u8;
            (file as u32, individual, (start..start + count).collect())
        })
    };
    let earlier_at = "2026-03-01T01:00:00Z";
    let later_at = "2026-03-02T01:00:00Z";
    let full =
        OpenPgpSnapshot::from_recorded_files(capture.clone(), earlier_at, recorded(earlier_at, 4))
            .unwrap();
    assert_eq!(
        OpenPgpSnapshot::decode_stored(&full.encode().unwrap()).as_ref(),
        Some(&full)
    );
    assert!(OpenPgpSnapshot::from_recorded_files(
        capture.clone(),
        earlier_at,
        recorded(earlier_at, 5)
    )
    .is_none());
    let mut later_capture = capture;
    later_capture.sequence = 2;
    later_capture.completed_at = "2026-03-02T00:00:00Z".into();
    let later =
        OpenPgpSnapshot::from_recorded_files(later_capture, later_at, recorded(later_at, 4))
            .unwrap();
    let pair = OpenPgpSnapshot::between_recorded(
        full,
        later,
        later_at,
        (0..MAX_KEYS as u8).map(|id| [id, id]).collect(),
    )
    .unwrap();
    assert!(pair.encode().unwrap().len() < MAX_SNAPSHOT_BYTES);
    assert!(
        matches!(pair.graph().unwrap().node("entry.127"), Some(Node::Occurrence { version_id: Some(id), .. }) if id == "version.63")
    );
    assert!(recorded_sizes_fit(
        [MAX_INPUT_BYTES as u64 - 1, 1].into_iter()
    ));
    assert!(!recorded_sizes_fit([MAX_INPUT_BYTES as u64, 1].into_iter()));
    assert!(!recorded_sizes_fit([1, 0].into_iter()));
    assert!(!recorded_sizes_fit([1; MAX_RECORDED_FILES + 1].into_iter()));
}

#[test]
fn recorded_openpgp_pair_fits_the_archive_with_dense_keyboxes() {
    use ds_domain::file_objects::history::Capture;

    let capture = |sequence, at: &str| {
        let files = (0..16).map(|file| {
            let entries = (0..4)
                .map(|key| PacketObservation {
                    key,
                    blob: Some(255),
                    packet: if key == 0 { 0 } else { 190 + key * 2 },
                    role: if key == 0 {
                        Role::Primary
                    } else {
                        Role::Subkey
                    },
                    version: 4,
                    algorithm: Algorithm::LegacyEd25519,
                    created_unix_seconds: 1_700_000_000 + 4 * file + u32::from(key),
                })
                .collect();
            let bindings = (1..4)
                .map(|key| BindingObservation {
                    primary: 0,
                    subkey: key,
                    signature_packet: 191 + key * 2,
                    created_unix_seconds: 1_700_000_000 + 4 * file + u32::from(key),
                    back_signature: true,
                })
                .collect();
            let individual = OpenPgpSnapshot::new(
                at,
                Encoding::Keybox,
                entries,
                Some(KeyboxCoverage {
                    openpgp_blobs: 1,
                    skipped_deleted_blobs: 255,
                    skipped_x509_blobs: 0,
                }),
            )
            .unwrap()
            .with_bindings(bindings)
            .unwrap();
            let start = (4 * file) as u8;
            (19_983 + file, individual, (start..start + 4).collect())
        });
        OpenPgpSnapshot::from_recorded_files(
            Capture {
                sequence,
                completed_at: at.into(),
                complete: false,
                profile_registry_version: 4,
                candidates: 19_999,
            },
            at,
            files,
        )
        .unwrap()
    };
    let pair = OpenPgpSnapshot::between_recorded(
        capture(i64::MAX - 1, "2026-03-01T00:00:00.123456789+00:00"),
        capture(i64::MAX, "2026-03-02T00:00:00.123456789+00:00"),
        "2026-03-03T00:00:00.123456789+00:00",
        (0..64).map(|key| [key, key]).collect(),
    )
    .expect("two full Keybox selections should fit the existing archive");
    let bytes = pair.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(OpenPgpSnapshot::decode_stored(&bytes), Some(pair));
}

#[test]
fn openpgp_snapshot_is_canonical_and_rebuilds_public_key_identity() {
    let report = OpenPgpSnapshot::decode(KEYBOX).unwrap();
    assert!(OpenPgpSnapshot::decode_stored(KEYBOX).is_none());
    let canonical = report.encode().unwrap();
    assert_eq!(OpenPgpSnapshot::decode_stored(&canonical), Some(report));
    let report = OpenPgpSnapshot::decode(&canonical).unwrap();
    let graph = report.graph().unwrap();
    assert!(graph.has_incomplete_coverage());
    let inventory = serde_json::to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["distinct_public_keys"], 2);
    assert_eq!(
        inventory["entries"][0]["asset"],
        inventory["entries"][1]["asset"]
    );
    assert_eq!(graph.graph().observations.len(), 3);
    assert_eq!(
        graph.graph().observations[2].rule_id,
        "openpgp.keybox.v1.subkey"
    );
}

#[test]
fn openpgp_snapshot_refuses_inconsistent_evidence_and_unrecognized_fields() {
    let sample: Value = serde_json::from_slice(KEYBOX).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/encoding", json!("binary")),
        ("/observed_at", json!("arbitrary")),
        ("/entries/0", json!([0, 0, 0, "primary", 4, "rsa", 0])),
        ("/entries/0/blob", Value::Null),
        ("/entries/0/role", json!("subkey")),
        ("/entries/0/packet", json!(1)),
        ("/entries/1/packet", json!(1)),
        ("/entries/1/blob", json!(0)),
        ("/entries/2/blob", json!(3)),
        ("/entries/2/packet", json!(255)),
        ("/entries/2/role", json!("primary")),
        ("/entries/2/key", json!(2)),
        ("/entries/1/created_unix_seconds", json!(1700000001)),
        ("/entries/0/algorithm", json!("x25519")),
        ("/entries/0/version", json!(6)),
        ("/keybox_coverage", Value::Null),
        ("/keybox_coverage/openpgp_blobs", json!(3)),
        ("/keybox_coverage/skipped_deleted_blobs", json!(256)),
    ] {
        let mut candidate = sample.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut candidate = sample.clone();
    candidate["entries"][0]["fingerprint"] = json!("SYNTHETIC-CANARY");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none());
    let mut missing = sample;
    missing.as_object_mut().unwrap().remove("keybox_coverage");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());
    assert!(OpenPgpSnapshot::decode(&[b' '; MAX_SNAPSHOT_BYTES + 1]).is_none());
}

#[test]
fn v2_binding_evidence_must_name_the_primary_and_subkey_in_the_same_block() {
    let mut sample: Value = serde_json::from_slice(KEYBOX).unwrap();
    sample["schema_version"] = json!(2);
    sample["verified_bindings"] = json!([{
        "primary":1,"subkey":2,"signature_packet":4,
        "created_unix_seconds":1700000100,"back_signature":false
    }]);
    let report = OpenPgpSnapshot::decode(&serde_json::to_vec(&sample).unwrap()).unwrap();
    assert_eq!(report.bindings().len(), 1);
    let graph = report.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 1);
    assert_eq!(graph.graph().relationships[0].relation, Relation::SignedBy);
    assert_eq!(graph.graph().relationships[0].from_id, "version.01");
    assert_eq!(graph.graph().relationships[0].to_id, "version.00");

    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/verified_bindings", json!([])),
        ("/verified_bindings", Value::Null),
        ("/verified_bindings/0/primary", json!(0)),
        ("/verified_bindings/0/subkey", json!(1)),
        ("/verified_bindings/0/signature_packet", json!(3)),
        ("/verified_bindings/0/signature_packet", json!(255)),
        (
            "/verified_bindings/0/created_unix_seconds",
            json!(1700000000),
        ),
        (
            "/verified_bindings/0/created_unix_seconds",
            json!(4294967295u32),
        ),
        ("/verified_bindings/0/back_signature", json!(true)),
    ] {
        let mut candidate = sample.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        assert!(
            OpenPgpSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{field}"
        );
    }
    let repeated = sample["verified_bindings"][0].clone();
    let mut duplicated = sample.clone();
    duplicated["verified_bindings"] = json!([repeated, repeated]);
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&duplicated).unwrap()).is_none());
    sample["verified_bindings"][0]["signature"] = json!("SYNTHETIC_PROOF_BYTES");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&sample).unwrap()).is_none());
}

#[test]
fn paired_openpgp_replays_matches_and_keeps_capture_specific_binding_evidence() {
    let bytes = include_bytes!("../../../fixtures/openpgp-paired-v3.json");
    let report = OpenPgpSnapshot::decode(bytes).unwrap();
    let view = report.comparison().unwrap();
    assert_eq!(view.both, ["key.00", "key.01"]);
    assert_eq!(view.later_only, ["key.02"]);
    assert!(view.earlier_only.is_empty());
    assert_eq!(
        (view.earlier_verified_bindings, view.later_verified_bindings),
        (1, 0)
    );
    let graph = report.graph().unwrap();
    assert_eq!(graph.graph().scan_runs.len(), 2);
    assert_eq!(graph.graph().relationships.len(), 1);
    assert_eq!(
        graph.graph().relationships[0].observed_at,
        view.earlier_observed_at
    );
    assert!(
        matches!(graph.node("entry.04"), Some(Node::Occurrence { version_id: Some(version), source_id, .. }) if version == "version.01" && source_id == "source.openpgp-later")
    );
    let inventory = serde_json::to_value(report.paired_inventory().unwrap()).unwrap();
    assert_eq!(inventory["earlier"]["keybox_coverage"]["openpgp_blobs"], 1);
    assert_eq!(inventory["later"]["entries"][2]["occurrence"], "entry.04");
    assert_eq!(inventory["distinct_public_keys"], 3);
    let canonical = report.encode().unwrap();
    assert_eq!(OpenPgpSnapshot::decode_stored(&canonical), Some(report));

    let original: Value = serde_json::from_slice(bytes).unwrap();
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/compared_at", json!("2026-02-01T00:00:00Z")),
        ("/later/observed_at", json!("2026-03-01T01:00:00+01:00")),
        ("/earlier/bindings/0/1", json!(0)),
        (
            "/earlier/entries/0",
            json!({"fingerprint":"SYNTHETIC-CANARY"}),
        ),
        (
            "/later/entries/0",
            json!([
                0,
                null,
                0,
                "primary",
                6,
                "ed25519",
                1700000000,
                "SYNTHETIC-CANARY"
            ]),
        ),
        ("/later/entries/2/6", json!(1700000200)),
        ("/matches", json!([[0, 1], [0, 2]])),
        ("/matches", json!([[0, 1], [1, 1]])),
        ("/matches", json!([[1, 2], [0, 1]])),
        ("/matches", json!([[0, 0]])),
        ("/matches", json!([[0, 3]])),
    ] {
        let mut bad = original.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        assert!(
            OpenPgpSnapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut bad = original;
    bad["earlier"]["path"] = json!("SYNTHETIC-CANARY");
    assert!(OpenPgpSnapshot::decode(&serde_json::to_vec(&bad).unwrap()).is_none());
}

#[test]
fn paired_openpgp_fits_the_existing_store_bound_with_two_full_binding_sets() {
    let capture = |at: &str| {
        let entries = (0..MAX_KEYS as u8)
            .map(|key| PacketObservation {
                key,
                blob: Some(255),
                packet: key.saturating_mul(2).saturating_sub(1),
                role: if key == 0 {
                    Role::Primary
                } else {
                    Role::Subkey
                },
                version: 4,
                algorithm: Algorithm::LegacyEd25519,
                created_unix_seconds: 1_700_000_000 + u32::from(key),
            })
            .collect();
        let bindings = (1..MAX_KEYS as u8)
            .map(|key| BindingObservation {
                primary: 0,
                subkey: key,
                signature_packet: key * 2,
                created_unix_seconds: 1_700_000_000 + u32::from(key),
                back_signature: true,
            })
            .collect();
        OpenPgpSnapshot::new(
            at,
            Encoding::Keybox,
            entries,
            Some(KeyboxCoverage {
                openpgp_blobs: 1,
                skipped_deleted_blobs: 255,
                skipped_x509_blobs: 0,
            }),
        )
        .unwrap()
        .with_bindings(bindings)
        .unwrap()
    };
    let pair = OpenPgpSnapshot::between(
        capture("2026-03-01T00:00:00Z"),
        capture("2026-03-02T00:00:00Z"),
        "2026-03-03T00:00:00Z",
        (0..MAX_KEYS as u8).map(|id| [id, id]).collect(),
    )
    .unwrap();
    let canonical = pair.encode().unwrap();
    assert!(canonical.len() < MAX_SNAPSHOT_BYTES);
    let graph = pair.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 2 * (MAX_KEYS - 1));
    assert!(
        matches!(graph.node("entry.127"), Some(Node::Occurrence { version_id: Some(version), .. }) if version == "version.63")
    );
    assert_eq!(OpenPgpSnapshot::decode_stored(&canonical), Some(pair));
}
