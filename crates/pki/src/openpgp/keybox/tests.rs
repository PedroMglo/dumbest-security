use super::{digest, keyblocks, SHA1_FOR_LEGACY_USE_ONLY};
use crate::openpgp::{project, MAX_INPUT};
use serde_json::{json, to_value};

const HEADER_AND_KEY: &[u8] = include_bytes!("../../../../../fixtures/openpgp-keybox-v1.kbx");
const AT: &str = "2026-03-01T00:00:00Z";
const HEADER: &[u8] = HEADER_AND_KEY.split_at(32).0;
const PRIMARY: &[u8] = HEADER_AND_KEY.split_at(122).1.split_at(53).0;

fn prefix() -> Vec<u8> {
    HEADER.to_vec()
}

fn sealed_blob(version: u8, kind: u8, count: u16, payload: &[u8]) -> Vec<u8> {
    let key_width = if version == 2 { 56 } else { 28 };
    let mut blob = vec![0; 20 + usize::from(count) * key_width];
    blob[4] = kind;
    blob[5] = version;
    blob[16..18].copy_from_slice(&count.to_be_bytes());
    blob[18..20].copy_from_slice(&(key_width as u16).to_be_bytes());
    // Empty serial, user ID and signature tables.
    blob.extend([0, 0, 0, 0, 0, 12, 0, 0, 0, 4]);
    blob.extend([0; 20]);
    let offset = blob.len() as u32;
    blob[8..12].copy_from_slice(&offset.to_be_bytes());
    blob[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    blob.extend_from_slice(payload);
    blob.extend([0; 20]);
    let length = blob.len() as u32;
    blob[..4].copy_from_slice(&length.to_be_bytes());
    seal(&mut blob);
    blob
}

fn seal(blob: &mut [u8]) {
    let end = blob.len() - 20;
    let (data, trailer) = blob.split_at_mut(end);
    trailer.copy_from_slice(digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref());
}

fn database(blobs: &[&[u8]]) -> Vec<u8> {
    let mut bytes = prefix();
    for blob in blobs {
        bytes.extend_from_slice(blob);
    }
    bytes
}

#[test]
fn v1_and_v2_records_keep_identity_positions_and_ignore_non_openpgp_payloads() {
    let v1 = &HEADER_AND_KEY[32..];
    let v2 = sealed_blob(2, 2, 1, PRIMARY);
    let x509 = sealed_blob(1, 3, 1, b"SYNTHETIC_IGNORED_CERTIFICATE");
    let mut deleted = v1.to_vec();
    deleted[4] = 0;
    let data = database(&[v1, &x509, &deleted, &v2]);
    let projected = project(&data, AT).unwrap();
    let graph = projected.graph().unwrap();
    let graph = graph.graph();
    assert_eq!(graph.observations.len(), 2);
    let metadata = to_value(projected.inventory().unwrap()).unwrap();
    assert_eq!(metadata["encoding"], "keybox");
    assert_eq!(metadata["distinct_public_keys"], 1);
    assert_eq!(
        metadata["keybox_coverage"],
        json!({"openpgp_blobs":2,"skipped_deleted_blobs":1,"skipped_x509_blobs":1})
    );
    assert_eq!(metadata["entries"][0]["blob"], 0);
    assert_eq!(metadata["entries"][1]["blob"], 3);
    assert_eq!(
        metadata["entries"][0]["asset"],
        metadata["entries"][1]["asset"]
    );
    assert!(!metadata.to_string().contains("SYNTHETIC_"));
    let locators = graph
        .nodes
        .iter()
        .filter_map(|node| match node {
            ds_domain::graph::Node::Occurrence { locator_id, .. } => Some(locator_id.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(locators, ["blob.00.packet.00", "blob.03.packet.00"]);

    let empty = project(HEADER, AT).unwrap();
    assert!(empty.graph().unwrap().has_incomplete_coverage());
    assert_eq!(
        to_value(empty.inventory().unwrap()).unwrap()["entries"],
        json!([])
    );
    let only_skipped = project(&database(&[&x509, &deleted]), AT).unwrap();
    assert_eq!(
        to_value(only_skipped.inventory().unwrap()).unwrap()["distinct_public_keys"],
        0
    );
}

#[test]
fn refuses_corrupt_blobs_truncations_and_indexes_crossing_the_keyblock() {
    let mut blob = sealed_blob(2, 2, 1, PRIMARY);
    let good = database(&[&blob]);
    for len in 0..good.len() {
        if len != HEADER.len() {
            assert!(project(&good[..len], AT).is_none());
        }
    }
    let last = blob.len() - 1;
    blob[last] ^= 1;
    assert!(project(&database(&[&blob]), AT).is_none());
    let good = sealed_blob(2, 2, 1, PRIMARY);
    // Recompute the checksum so each malformed index must fail structurally.
    for (offset, replacement) in [
        (4, &[4][..]),
        (5, &[3][..]),
        (6, &[0, 1][..]),
        (6, &[0, 4][..]),
        (8, &7u32.to_be_bytes()[..]),
        (8, &u32::MAX.to_be_bytes()[..]),
        (12, &0u32.to_be_bytes()[..]),
        (12, &u32::MAX.to_be_bytes()[..]),
        (16, &0u16.to_be_bytes()[..]),
        (16, &u16::MAX.to_be_bytes()[..]),
        (18, &55u16.to_be_bytes()[..]),
        (76, &u16::MAX.to_be_bytes()[..]),
        (78, &u16::MAX.to_be_bytes()[..]),
        (80, &11u16.to_be_bytes()[..]),
        (82, &u16::MAX.to_be_bytes()[..]),
        (84, &3u16.to_be_bytes()[..]),
        (102, &u32::MAX.to_be_bytes()[..]),
    ] {
        let mut malformed = good.clone();
        malformed[offset..offset + replacement.len()].copy_from_slice(replacement);
        seal(&mut malformed);
        assert!(keyblocks(&database(&[&malformed])).is_none(), "{offset}");
    }
}

#[test]
fn refuses_embedded_secret_packets_extra_primary_keys_and_budget_overflows() {
    let good = sealed_blob(2, 2, 1, PRIMARY);
    let mut subkey = PRIMARY.to_vec();
    subkey[0] = 0xb8;
    let mut secret = PRIMARY.to_vec();
    secret[0] = 0x9c;
    for wrong in [
        sealed_blob(2, 2, 2, PRIMARY),
        sealed_blob(2, 2, 2, &PRIMARY.repeat(2)),
        sealed_blob(2, 2, 1, &subkey),
        sealed_blob(2, 2, 1, &secret),
        sealed_blob(2, 2, 1, &[PRIMARY, &secret].concat()),
    ] {
        assert!(project(&database(&[&good, &wrong]), AT).is_none());
    }
    let exact = database(&[good.as_slice(); 64]);
    let over = database(&[good.as_slice(); 65]);
    assert_eq!(
        project(&exact, AT)
            .unwrap()
            .graph()
            .unwrap()
            .graph()
            .observations
            .len(),
        64
    );
    assert!(project(&over, AT).is_none());

    let marker = &[0, 0, 0, 5, 0][..];
    assert!(project(&database(&[marker; 256]), AT).is_some());
    assert!(project(&database(&[marker; 257]), AT).is_none());
    let user_id = [0xcd, 1, b'x'];
    let keyblock = [PRIMARY, &user_id.repeat(128)].concat();
    let blob = sealed_blob(1, 2, 1, &keyblock);
    assert!(project(&database(&[&blob]), AT).is_some());
    assert!(project(&database(&[&blob, &blob]), AT).is_none());
    let mut oversized = exact;
    oversized.resize(MAX_INPUT + 1, 0);
    assert!(project(&oversized, AT).is_none());
}

#[test]
fn v2_index_can_describe_v6_primary_and_subkey_packets() {
    let fixed_key = |tag: u8, algorithm: u8| {
        let mut bytes = vec![0xc0 | tag, 42, 6, 0, 0, 0, 1, algorithm, 0, 0, 0, 32];
        bytes.extend([0x42; 32]);
        bytes
    };
    let packets = [fixed_key(6, 27), fixed_key(14, 25)].concat();
    let matched = sealed_blob(2, 2, 2, &packets);
    let report = project(&database(&[&matched]), AT).unwrap();
    let inventory = to_value(report.inventory().unwrap()).unwrap();
    assert_eq!(inventory["entries"][0]["algorithm"], "ed25519");
    assert_eq!(inventory["entries"][1]["algorithm"], "x25519");
    assert_eq!(inventory["entries"][1]["role"], "subkey");
    assert_eq!(inventory["entries"][0]["version"], 6);
    assert_eq!(
        report.graph().unwrap().graph().observations[1].rule_id,
        "openpgp.keybox.v1.subkey"
    );
}
