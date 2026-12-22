use super::{check, PRIMARY_BINDING, SUBKEY_BINDING};
use crate::openpgp::project;
use ds_domain::{graph::Relation, openpgp::OpenPgpSnapshot};
use ring::{
    digest::{self, SHA256, SHA384, SHA512},
    rand::SystemRandom,
    signature::{self, Ed25519KeyPair, KeyPair},
};

const CREATED: u32 = 1_700_000_000;
const AT: &str = "2026-03-01T00:00:00Z";
const ED_OID: &[u8] = b"\x2b\x06\x01\x04\x01\xda\x47\x0f\x01";
const X_OID: &[u8] = b"\x2b\x06\x01\x04\x01\x97\x55\x01\x05\x01";

fn mpi(output: &mut Vec<u8>, value: &[u8]) {
    let first = value.iter().position(|byte| *byte != 0).unwrap();
    let value = &value[first..];
    let bits = u16::try_from(value.len() * 8 - value[0].leading_zeros() as usize).unwrap();
    output.extend_from_slice(&bits.to_be_bytes());
    output.extend_from_slice(value);
}

fn key(version: u8, algorithm: u8, material: &[u8]) -> Vec<u8> {
    let mut body = vec![version];
    body.extend(CREATED.to_be_bytes());
    body.push(algorithm);
    if version == 6 {
        body.extend((material.len() as u32).to_be_bytes());
    }
    body.extend_from_slice(material);
    body
}

fn curve_key(algorithm: u8, oid: &[u8], point: &[u8]) -> Vec<u8> {
    let mut material = vec![oid.len() as u8];
    material.extend_from_slice(oid);
    mpi(&mut material, point);
    if algorithm == 18 {
        material.extend([3, 1, 8, 7]);
    }
    key(4, algorithm, &material)
}

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xc0 | tag, 255];
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn key_hash_input(output: &mut Vec<u8>, body: &[u8], version: u8) {
    if version == 4 {
        output.push(0x99);
        output.extend((body.len() as u16).to_be_bytes());
    } else {
        output.push(0x9b);
        output.extend((body.len() as u32).to_be_bytes());
    }
    output.extend_from_slice(body);
}

fn sections(when: u32, flags: u8) -> Vec<u8> {
    let mut out = vec![5, 0x82];
    out.extend(when.to_be_bytes());
    out.extend([2, 0x9b, flags]);
    out
}

fn section(version: u8, dst: &mut Vec<u8>, bytes: &[u8]) {
    if version == 4 {
        dst.extend((bytes.len() as u16).to_be_bytes());
    } else {
        dst.extend((bytes.len() as u32).to_be_bytes());
    }
    dst.extend_from_slice(bytes);
}

fn make_signature(
    version: u8,
    kind: u8,
    (algorithm, hash): (u8, u8),
    signed: [&[u8]; 2],
    hashed: &[u8],
    unhashed: &[u8],
    sign: impl FnOnce(&[u8], &[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut body = vec![version, kind, algorithm, hash];
    section(version, &mut body, hashed);
    let digest_algorithm = match hash {
        8 => &SHA256,
        9 => &SHA384,
        10 => &SHA512,
        _ => unreachable!(),
    };
    let salt = vec![
        0x5b;
        if version == 4 {
            0
        } else {
            digest_algorithm.output_len() / 2
        }
    ];
    let mut message = salt.clone();
    for key in signed {
        key_hash_input(&mut message, key, version);
    }
    message.extend_from_slice(&body);
    message.extend([version, 0xff]);
    message.extend((body.len() as u32).to_be_bytes());
    let digest = digest::digest(digest_algorithm, &message);
    section(version, &mut body, unhashed);
    body.extend_from_slice(&digest.as_ref()[..2]);
    if version == 6 {
        body.push(salt.len() as u8);
        body.extend(salt);
    }
    body.extend(sign(&message, digest.as_ref()));
    body
}

fn legacy_ed(key: &Ed25519KeyPair) -> Vec<u8> {
    curve_key(
        22,
        ED_OID,
        &[&[0x40][..], key.public_key().as_ref()].concat(),
    )
}

fn legacy_x() -> Vec<u8> {
    curve_key(18, X_OID, &[&[0x40][..], &[0x35; 32]].concat())
}

fn mpi_signature(signature: &[u8]) -> Vec<u8> {
    let mut encoded = Vec::new();
    let (first, second) = signature.split_at(signature.len() / 2);
    mpi(&mut encoded, first);
    mpi(&mut encoded, second);
    encoded
}

#[test]
fn v6_ed25519_verifies_salted_binding_and_reconstructs_the_graph() {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[0x51; 32]).unwrap();
    let primary = key(6, 27, signer.public_key().as_ref());
    let subkey = key(6, 25, &[0x24; 32]);
    let mut hashed = sections(CREATED, 12);
    let mut input = Vec::new();
    key_hash_input(&mut input, &primary, 6);
    let issuer = digest::digest(&SHA256, &input);
    hashed.extend([34, 33, 6]);
    hashed.extend_from_slice(issuer.as_ref());
    let sign = |_: &[u8], digest: &[u8]| signer.sign(digest).as_ref().to_vec();
    let signature = make_signature(
        6,
        SUBKEY_BINDING,
        (27, 10),
        [&primary, &subkey],
        &hashed,
        &[],
        sign,
    );
    let binary = [
        packet(6, &primary),
        packet(14, &subkey),
        packet(2, &signature),
    ]
    .concat();
    let report = project(&binary, AT).unwrap();
    assert_eq!(report.bindings().len(), 1);
    assert_eq!(report.bindings()[0].created_unix_seconds, CREATED);
    assert!(!report.bindings()[0].back_signature);
    let encoded = report.encode().unwrap();
    assert_eq!(
        OpenPgpSnapshot::decode_stored(&encoded).as_ref(),
        Some(&report)
    );
    let graph = report.graph().unwrap();
    let link = &graph.graph().relationships[0];
    assert_eq!(link.relation, Relation::SignedBy);
    assert_eq!(link.from_id, "version.01");
    assert_eq!(link.to_id, "version.00");
    assert_eq!(link.observed_at, AT);
    assert!(link.valid_from.is_none() && link.valid_to.is_none());

    let different_subkey = key(6, 25, &[0x25; 32]);
    assert!(check(&primary, &different_subkey, &signature, i64::from(CREATED)).is_none());
    assert!(check(&primary, &subkey, &signature, i64::from(CREATED) - 1).is_none());
    for end in 0..signature.len() {
        assert!(check(&primary, &subkey, &signature[..end], i64::from(CREATED)).is_none());
    }
    for index in 0..signature.len() {
        // All bytes in this specific fixture belong to the authenticated
        // input, framing, or the signature itself, with no unhashed fields.
        let mut modified = signature.clone();
        modified[index] ^= 0x01;
        // Flipping only the handled critical bit is still hashed.
        assert!(
            check(&primary, &subkey, &modified, i64::from(CREATED)).is_none(),
            "{index}"
        );
    }
    let mut altered = binary.clone();
    *altered.last_mut().unwrap() ^= 1;
    let failed = project(&altered, AT).unwrap();
    assert!(failed.bindings().is_empty());
    assert!(failed.graph().unwrap().graph().relationships.is_empty());
    let displaced = [
        packet(6, &primary),
        packet(14, &subkey),
        packet(13, b"SYNTHETIC_UNRELATED_UID"),
        packet(2, &signature),
    ]
    .concat();
    assert!(project(&displaced, AT).unwrap().bindings().is_empty());
}

#[test]
fn v4_signing_subkey_requires_a_verified_embedded_back_signature() {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[0x71; 32]).unwrap();
    let secondary = Ed25519KeyPair::from_seed_unchecked(&[0x72; 32]).unwrap();
    let primary = legacy_ed(&signer);
    let subkey = legacy_ed(&secondary);
    let now = i64::from(CREATED) + 1;
    let sections = sections(CREATED, 2);
    let back = make_signature(
        4,
        PRIMARY_BINDING,
        (22, 10),
        [&primary, &subkey],
        &sections,
        &[],
        |_, digest| mpi_signature(secondary.sign(digest).as_ref()),
    );
    let embedded = |signature: &[u8]| {
        let mut bytes = vec![(signature.len() + 1) as u8, 32];
        bytes.extend_from_slice(signature);
        bytes
    };
    let forward = |unhashed: &[u8]| {
        make_signature(
            4,
            SUBKEY_BINDING,
            (22, 10),
            [&primary, &subkey],
            &sections,
            unhashed,
            |_, digest| mpi_signature(signer.sign(digest).as_ref()),
        )
    };
    assert_eq!(
        check(&primary, &subkey, &forward(&embedded(&back)), now),
        Some((CREATED, true))
    );
    assert!(check(&primary, &subkey, &forward(&[]), now).is_none());
    let mut corrupted = back.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(check(&primary, &subkey, &forward(&embedded(&corrupted)), now).is_none());
    assert!(check(&primary, &subkey, &forward(&embedded(&forward(&[]))), now).is_none());
}

#[test]
fn v4_ecdsa_verifies_the_binding_and_refuses_critical_or_expired_metadata() {
    let rng = SystemRandom::new();
    for (algorithm, oid, hash) in [
        (
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &b"\x2a\x86\x48\xce\x3d\x03\x01\x07"[..],
            8,
        ),
        (
            &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
            &b"\x2b\x81\x04\x00\x22"[..],
            9,
        ),
    ] {
        let der = signature::EcdsaKeyPair::generate_pkcs8(algorithm, &rng).unwrap();
        let signer = signature::EcdsaKeyPair::from_pkcs8(algorithm, der.as_ref(), &rng).unwrap();
        let primary = curve_key(19, oid, signer.public_key().as_ref());
        let subkey = legacy_x();
        let observe = i64::from(CREATED) + 2;
        let hashed = sections(CREATED, 12);
        let issue = |fields: &[u8]| {
            make_signature(
                4,
                SUBKEY_BINDING,
                (19, hash),
                [&primary, &subkey],
                fields,
                &[],
                |message, _| mpi_signature(signer.sign(&rng, message).unwrap().as_ref()),
            )
        };
        assert_eq!(
            check(&primary, &subkey, &issue(&hashed), observe),
            Some((CREATED, false))
        );
        let mut critical = hashed.clone();
        critical.extend([2, 0xfe, 0]);
        assert!(check(&primary, &subkey, &issue(&critical), observe).is_none());
        let mut expired = hashed.clone();
        expired.extend([5, 3, 0, 0, 0, 2]);
        assert!(check(&primary, &subkey, &issue(&expired), observe).is_none());
        let unsigned_time = make_signature(
            4,
            SUBKEY_BINDING,
            (19, hash),
            [&primary, &subkey],
            &[],
            &hashed,
            |message, _| mpi_signature(signer.sign(&rng, message).unwrap().as_ref()),
        );
        assert!(check(&primary, &subkey, &unsigned_time, observe).is_none());
    }
}
