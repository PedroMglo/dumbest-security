use ds_domain::{
    graph::Node,
    ssh::{
        Algorithm, HostEvidence, HostRole, InputKind, KeyObservation, SshSnapshot, MAX_RECORDS,
        MAX_SNAPSHOT_BYTES,
    },
    RunId,
};
use serde_json::{json, Value};

const FIXTURE: &[u8] = include_bytes!("../../../fixtures/ssh-snapshot-v1.json");
const PAIRED: &[u8] = include_bytes!("../../../fixtures/ssh-paired-snapshot-v2.json");
const RECORDED: &[u8] = include_bytes!("../../../fixtures/ssh-recorded-snapshot-v5.json");
const RECORDED_PAIR: &[u8] = include_bytes!("../../../fixtures/ssh-recorded-pair-v6.json");

#[test]
fn recorded_pair_keeps_both_source_contexts_and_checks_the_compact_host_evidence() {
    let report = SshSnapshot::decode(RECORDED_PAIR).unwrap();
    assert_eq!(
        SshSnapshot::decode_stored(&report.encode().unwrap()).as_ref(),
        Some(&report)
    );
    let comparison = serde_json::to_value(report.comparison().unwrap()).unwrap();
    assert_eq!(comparison["both"], json!(["key.00"]));
    assert_eq!(comparison["earlier_only"], json!(["key.01"]));
    assert_eq!(comparison["later_only"], json!(["key.02"]));
    assert_eq!(
        comparison["recorded"]["sources"][1]["capture"]["sequence"],
        18
    );
    assert_eq!(
        comparison["recorded"]["sources"][1]["files"][2],
        json!({"ordinal": 2, "lines": []})
    );
    let entries = comparison["recorded"]["entries"].as_array().unwrap();
    assert_eq!(entries[1]["host_role"], "cert_authority");
    assert_eq!(entries[1]["hashed_host"], true);
    assert_eq!(entries[2]["host_role"], "revoked");
    assert_eq!(entries[2]["capture"], "later");
    let inventory = serde_json::to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["entries"], comparison["recorded"]["entries"]);
    assert_eq!(
        inventory["recorded_sources"],
        comparison["recorded"]["sources"]
    );
    let graph = report.graph().unwrap();
    for (entry, expected) in [
        ("entry.00", "capture.17.occ.00001.line.3"),
        ("entry.02", "capture.18.occ.00000.line.2"),
        ("entry.04", "capture.18.occ.00001.line.1"),
    ] {
        assert!(
            matches!(graph.node(entry), Some(Node::Occurrence { locator_id, version_id: Some(version), .. }) if locator_id == expected && version == "version.00")
        );
    }
    assert_eq!(graph.graph().scan_runs.len(), 2);
    assert!(graph.has_incomplete_coverage() && graph.graph().relationships.is_empty());

    let original: Value = serde_json::from_slice(RECORDED_PAIR).unwrap();
    for (path, value) in [
        ("/schema_version", json!(4)),
        ("/captures/recorded", json!(null)),
        ("/captures/recorded/sources/0/capture/sequence", json!(18)),
        (
            "/captures/recorded/sources/1/capture/completed_at",
            json!("2026-02-27T00:00:00Z"),
        ),
        (
            "/captures/recorded/sources/1/capture/completed_at",
            json!("2026-03-03T00:00:00Z"),
        ),
        ("/captures/recorded/sources/1/files/1/lines", json!([1, 2])),
        ("/captures/recorded/sources/1/files/1/ordinal", json!(0)),
        ("/captures/recorded/host_flags", json!([0, 3, 4, 0])),
        ("/captures/recorded/host_flags/4", json!(6)),
        ("/captures/recorded/host_flags/4", json!("revoked")),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut conflicting = original;
    conflicting["hosts"] = json!(vec![json!(["key", false]); 5]);
    assert!(SshSnapshot::decode(&serde_json::to_vec(&conflicting).unwrap()).is_none());
}

#[test]
fn recorded_pair_fits_the_existing_store_at_both_capture_limits() {
    use ds_domain::{
        file_objects::history::Capture,
        ssh::{RecordedSshSources, SshFile, MAX_RECORDED_FILES},
    };

    let earlier_at = "2026-03-01T00:00:00.123456789Z";
    let later_at = "2026-03-02T00:00:00.123456789Z";
    let compared_at = "2026-03-03T00:00:00.123456789Z";
    let entries = |start| {
        (start..start + MAX_RECORDS)
            .map(|key| KeyObservation {
                key: key as u8,
                algorithm: Algorithm::FidoEcdsaP256,
                options_present: false,
            })
            .collect()
    };
    let source = |sequence, completed_at: &str| RecordedSshSources {
        capture: Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: false,
            profile_registry_version: 4,
            candidates: 19_999,
        },
        files: (0..MAX_RECORDED_FILES)
            .map(|file| SshFile {
                ordinal: 19_000 + file as u32,
                lines: (0..MAX_RECORDS / MAX_RECORDED_FILES)
                    .map(|line| 61_000 + line as u16)
                    .collect(),
            })
            .collect(),
    };
    let report = SshSnapshot::known_hosts_between(
        compared_at,
        [(earlier_at, entries(0)), (later_at, entries(MAX_RECORDS))],
        vec![HostEvidence(HostRole::CertAuthority, false); 2 * MAX_RECORDS],
    )
    .unwrap()
    .with_recorded_captures([source(i64::MAX - 1, earlier_at), source(i64::MAX, later_at)])
    .unwrap();
    let bytes = report.encode().unwrap();
    assert!(bytes.len() <= MAX_SNAPSHOT_BYTES);
    assert_eq!(SshSnapshot::decode_stored(&bytes).as_ref(), Some(&report));
    assert_eq!(
        report.graph().unwrap().graph().observations.len(),
        2 * MAX_RECORDS
    );
}

#[test]
fn recorded_snapshot_preserves_catalog_positions_and_rejects_conflicting_sources() {
    let report = SshSnapshot::decode(RECORDED).unwrap();
    let bytes = report.encode().unwrap();
    assert_eq!(SshSnapshot::decode_stored(&bytes).as_ref(), Some(&report));
    let inventory = serde_json::to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["recorded_capture"]["sequence"], 17);
    assert_eq!(inventory["recorded_capture"]["complete"], false);
    assert_eq!(
        inventory["entries"][2]["recorded_position"],
        json!({"ordinal":0,"line":2})
    );
    assert_eq!(inventory["entries"][2]["host_role"], "revoked");
    assert_eq!(inventory["entries"][1]["hashed_host"], true);
    let graph = report.graph().unwrap();
    assert!(
        matches!(graph.node("entry.02"), Some(Node::Occurrence { locator_id, version_id: Some(version), .. }) if locator_id == "capture.17.occ.00000.line.2" && version == "version.00")
    );
    assert!(graph.has_incomplete_coverage());
    assert!(graph.graph().relationships.is_empty());
    assert!(report.comparison().is_none());

    let original: Value = serde_json::from_slice(RECORDED).unwrap();
    for (path, value) in [
        ("/schema_version", json!(3)),
        ("/recorded_sources", json!(null)),
        ("/recorded_sources/capture/sequence", json!(0)),
        (
            "/recorded_sources/capture/completed_at",
            json!("2026-03-02T00:00:00Z"),
        ),
        ("/recorded_sources/capture/candidates", json!(1)),
        ("/recorded_sources/files/1/ordinal", json!(1)),
        ("/recorded_sources/files/0/lines", json!([])),
        ("/recorded_sources/files/0/lines", json!([0, 5])),
        ("/recorded_sources/files/0/lines", json!([5, 3])),
        ("/recorded_sources/files/0/lines", json!([3, 3])),
        ("/recorded_sources/files/0/lines", json!([3, 5, 7])),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut without_sources = original;
    without_sources
        .as_object_mut()
        .unwrap()
        .remove("recorded_sources");
    assert!(SshSnapshot::decode(&serde_json::to_vec(&without_sources).unwrap()).is_none());
}

#[test]
fn snapshot_round_trips_public_key_occurrences_and_omits_access_claims() {
    let report = SshSnapshot::decode(FIXTURE).unwrap();
    assert!(SshSnapshot::decode_stored(FIXTURE).is_none());
    let canonical = report.encode().unwrap();
    assert_eq!(canonical, br#"{"schema_version":1,"observed_at":"2026-03-01T00:00:00Z","input_kind":"authorized_keys","entries":[{"key":0,"algorithm":"ed25519","options_present":false},{"key":1,"algorithm":"fido_ecdsa_p256","options_present":false},{"key":0,"algorithm":"ed25519","options_present":true}]}"#);
    assert_eq!(SshSnapshot::decode_stored(&canonical), Some(report));
    let report = SshSnapshot::decode_stored(&canonical).unwrap();
    let graph = report.graph().unwrap();
    for (occurrence, expected) in [
        ("entry.00", "version.00"),
        ("entry.01", "version.01"),
        ("entry.02", "version.00"),
    ] {
        assert!(
            matches!(graph.node(occurrence), Some(Node::Occurrence { version_id: Some(version), .. }) if version == expected)
        );
    }
    assert!(graph.has_incomplete_coverage());
    assert!(graph.graph().relationships.is_empty());
    let summary =
        SshSnapshot::stored_summary(&RunId::parse("report").unwrap(), &canonical).unwrap();
    assert_eq!(summary.input_kind, InputKind::AuthorizedKeys);
    assert_eq!(summary.entries, 3);
    assert_eq!(summary.distinct_public_keys, 2);
}

#[test]
fn snapshot_requires_closed_records_and_consistent_report_local_groups() {
    let original: Value = serde_json::from_slice(FIXTURE).unwrap();
    for (path, value) in [
        ("/schema_version", json!(2)),
        ("/observed_at", json!("SYNTHETIC-CANARY")),
        ("/input_kind", json!("public")),
        ("/entries", json!([])),
        ("/entries/0", json!([0, "ed25519", false])),
        ("/entries/0/key", json!(1)),
        ("/entries/1/key", json!(2)),
        ("/entries/2/key", json!(64)),
        ("/entries/2/algorithm", json!("rsa")),
        ("/entries/2/algorithm", json!("SYNTHETIC-CANARY")),
        ("/entries/2/options_present", json!("SYNTHETIC-CANARY")),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut raw = original;
    raw["entries"][0]["public_blob"] = json!("SYNTHETIC-CANARY");
    assert!(SshSnapshot::decode(&serde_json::to_vec(&raw).unwrap()).is_none());
    let duplicate = br#"{"schema_version":1,"schema_version":1,"observed_at":"2026-03-01T00:00:00Z","input_kind":"public","entries":[{"key":0,"algorithm":"ed25519","options_present":false}]}"#;
    assert!(SshSnapshot::decode(duplicate).is_none());
    assert!(SshSnapshot::decode(&vec![b' '; MAX_SNAPSHOT_BYTES + 1]).is_none());

    let report = |count| {
        SshSnapshot::new(
            "2026-03-01T00:00:00Z",
            InputKind::AuthorizedKeys,
            (0..count)
                .map(|key| KeyObservation {
                    key: key as u8,
                    algorithm: Algorithm::FidoEcdsaP256,
                    options_present: false,
                })
                .collect(),
        )
    };
    let dense = report(MAX_RECORDS).unwrap();
    let bytes = dense.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(SshSnapshot::decode_stored(&bytes), Some(dense));
    assert!(report(MAX_RECORDS + 1).is_none());
}

#[test]
fn paired_snapshot_preserves_capture_times_and_shares_only_the_matching_version() {
    let report = SshSnapshot::decode(PAIRED).unwrap();
    let bytes = report.encode().unwrap();
    assert_eq!(SshSnapshot::decode_stored(&bytes), Some(report));
    let report = SshSnapshot::decode_stored(&bytes).unwrap();
    let comparison = serde_json::to_value(report.comparison().unwrap()).unwrap();
    assert_eq!(
        comparison,
        json!({
            "earlier_observed_at":"2026-03-01T00:00:00Z", "later_observed_at":"2026-03-02T00:00:00Z",
            "compared_at":"2026-03-03T00:00:00Z", "both":["key.01"], "earlier_only":["key.00"], "later_only":["key.02"]
        })
    );
    let inventory = serde_json::to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["entries"][2]["capture"], "earlier");
    assert_eq!(inventory["entries"][3]["capture"], "later");
    let graph = report.graph().unwrap();
    assert!(
        matches!(graph.node("entry.01"), Some(Node::Occurrence { source_id, version_id: Some(version), .. }) if source_id == "source.ssh-earlier" && version == "version.01")
    );
    assert!(
        matches!(graph.node("entry.03"), Some(Node::Occurrence { source_id, version_id: Some(version), .. }) if source_id == "source.ssh-later" && version == "version.01")
    );
    assert_eq!(
        graph.graph().observations[2].observed_at,
        "2026-03-01T00:00:00Z"
    );
    assert_eq!(
        graph.graph().observations[3].observed_at,
        "2026-03-02T00:00:00Z"
    );
    assert!(graph.graph().relationships.is_empty());
    assert!(graph.has_incomplete_coverage());
}

#[test]
fn paired_record_limits_and_capture_boundaries_are_validated() {
    let original: Value = serde_json::from_slice(PAIRED).unwrap();
    for (path, value) in [
        ("/input_kind", json!("public")),
        (
            "/captures",
            json!([
                "2026-03-01T00:00:00Z",
                "2026-03-02T00:00:00Z",
                ["ed25519"],
                [[0, false]],
                []
            ]),
        ),
        ("/captures", Value::Null),
        (
            "/captures/later_observed_at",
            json!("2026-03-01T01:00:00+01:00"),
        ),
        ("/captures/later_observed_at", json!("2026-04-02T00:00:00Z")),
        ("/captures/keys/2", json!("SYNTHETIC-CANARY")),
        ("/captures/earlier/0", json!([1, false])),
        ("/captures/earlier/1", json!([1, false, 1])),
        (
            "/captures/earlier/1",
            json!({"key":1,"options_present":false}),
        ),
        ("/captures/later/1", json!([3, false])),
        ("/captures/later", json!([[1, true]])),
        ("/captures/later", json!(vec![(2, false); MAX_RECORDS + 1])),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut mixed = original;
    mixed["entries"] = json!([]);
    assert!(SshSnapshot::decode(&serde_json::to_vec(&mixed).unwrap()).is_none());

    let observations = |start| {
        (start..start + MAX_RECORDS)
            .map(|key| KeyObservation {
                key: key as u8,
                algorithm: Algorithm::FidoEcdsaP256,
                options_present: false,
            })
            .collect()
    };
    let longest = |day| format!("2026-03-0{day}T00:00:00.{}Z", "0".repeat(43));
    let report = SshSnapshot::between(
        &longest(3),
        InputKind::Public,
        [
            (&longest(1), observations(0)),
            (&longest(2), observations(MAX_RECORDS)),
        ],
    )
    .unwrap();
    let bytes = report.encode().unwrap();
    assert!(bytes.len() < MAX_SNAPSHOT_BYTES);
    assert_eq!(SshSnapshot::decode_stored(&bytes), Some(report));
    let none = SshSnapshot::between(
        "2026-03-02T00:00:00Z",
        InputKind::Public,
        [
            ("2026-03-01T00:00:00Z", vec![]),
            ("2026-03-02T00:00:00Z", vec![]),
        ],
    )
    .unwrap();
    assert!(none.graph().unwrap().has_incomplete_coverage());
    assert_eq!(
        serde_json::to_value(none.comparison().unwrap()).unwrap()["both"],
        json!([])
    );
}

#[test]
fn host_metadata_is_closed_and_bound_to_the_exact_occurrence_order() {
    const HOSTS: &[u8] = include_bytes!("../../../fixtures/ssh-known-hosts-paired-v4.json");
    let report = SshSnapshot::decode(HOSTS).unwrap();
    assert_eq!(report.comparison().unwrap().both, ["key.00", "key.01"]);
    let graph = report.graph().unwrap();
    assert!(
        matches!(graph.node("entry.02"), Some(Node::Occurrence { version_id: Some(version), .. }) if version == "version.00")
    );
    assert_eq!(
        graph.graph().observations[2].rule_id,
        "ssh.known-hosts.v1.revoked-marker.ed25519"
    );
    assert!(graph.graph().relationships.is_empty());
    let inventory = serde_json::to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["entries"][2]["host_role"], "revoked");
    assert_eq!(inventory["entries"][2]["hashed_host"], true);
    let encoded = report.encode().unwrap();
    assert_eq!(SshSnapshot::decode_stored(&encoded), Some(report));

    let original: Value = serde_json::from_slice(HOSTS).unwrap();
    for (path, value) in [
        ("/input_kind", json!("authorized_keys")),
        ("/schema_version", json!(2)),
        ("/hosts", Value::Null),
        ("/hosts", json!([["revoked", true]])),
        ("/hosts/0", json!(["revoked", true, "SYNTHETIC-CANARY"])),
        (
            "/hosts/0",
            json!({"role":"key","hostname":"SYNTHETIC-CANARY"}),
        ),
        ("/hosts/0/0", json!("unknown")),
        ("/captures/later/1/1", json!(true)),
    ] {
        let mut candidate = original.clone();
        *candidate.pointer_mut(path).unwrap() = value;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&candidate).unwrap()).is_none(),
            "{path}"
        );
    }
    let mut missing = original;
    missing.as_object_mut().unwrap().remove("hosts");
    assert!(SshSnapshot::decode(&serde_json::to_vec(&missing).unwrap()).is_none());

    let observations = |start| {
        (start..start + MAX_RECORDS)
            .map(|key| KeyObservation {
                key: key as u8,
                algorithm: Algorithm::FidoEcdsaP256,
                options_present: false,
            })
            .collect()
    };
    let longest = |day| format!("2026-03-0{day}T00:00:00.{}Z", "0".repeat(43));
    let dense = SshSnapshot::known_hosts_between(
        &longest(3),
        [
            (&longest(1), observations(0)),
            (&longest(2), observations(MAX_RECORDS)),
        ],
        vec![HostEvidence(HostRole::CertAuthority, false); 2 * MAX_RECORDS],
    )
    .unwrap();
    let bytes = dense.encode().unwrap();
    assert!(bytes.len() <= MAX_SNAPSHOT_BYTES);
    assert_eq!(SshSnapshot::decode_stored(&bytes), Some(dense));
}
#[test]
fn certificate_snapshot_keeps_full_record_and_timestamp_bounds() {
    use ds_domain::{
        file_objects::history::Capture,
        ssh::{
            certificate::{CertificateGroup, CertificateKind},
            Algorithm, InputKind, RecordedSshSources, SshFile, SshSnapshot, MAX_SNAPSHOT_BYTES,
        },
        RunId,
    };
    let groups = (0..64)
        .map(|offset| CertificateGroup {
            algorithm: Algorithm::FidoEcdsaP256,
            kind: CertificateKind::Host,
            valid_after: u64::MAX - offset,
            valid_before: u64::MAX,
        })
        .collect();
    let at = "2026-03-01T00:00:00Z";
    let snapshot = SshSnapshot::certificates(at, groups, (0..64).collect()).unwrap();
    let snapshot = snapshot
        .with_recorded_sources(RecordedSshSources {
            capture: Capture {
                sequence: 17,
                completed_at: at.into(),
                complete: true,
                profile_registry_version: 5,
                candidates: 19_999,
            },
            files: (19_983..19_999)
                .map(|ordinal| SshFile {
                    ordinal,
                    lines: vec![65_532, 65_533, 65_534, 65_535],
                })
                .collect(),
        })
        .unwrap();
    let encoded = snapshot.encode().unwrap();
    assert!(encoded.len() <= MAX_SNAPSHOT_BYTES);
    assert_eq!(
        SshSnapshot::decode_stored(&encoded).as_ref(),
        Some(&snapshot)
    );
    let summary =
        SshSnapshot::stored_summary(&RunId::parse("certificates").unwrap(), &encoded).unwrap();
    assert_eq!(summary.input_kind, InputKind::Certificates);
    assert_eq!(summary.distinct_certificates, Some(64));
    assert_eq!(summary.distinct_public_keys, 0);
    let first = &snapshot.inventory().unwrap().entries[0];
    assert_eq!(first.certificate.unwrap().valid_before, None);
    assert_eq!(first.certificate.unwrap().valid_after, u64::MAX);
    assert!(snapshot.graph().unwrap().node("certificate.63").is_some());

    let wire: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    for (field, invalid) in [
        ("/schema_version", serde_json::json!(5)),
        ("/input_kind", serde_json::json!("public")),
        ("/certificates/entries/0", serde_json::json!(1)),
        ("/certificates/groups/0/1", serde_json::json!("service")),
        ("/recorded_sources/files/0/lines/0", serde_json::json!(0)),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            SshSnapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
}
