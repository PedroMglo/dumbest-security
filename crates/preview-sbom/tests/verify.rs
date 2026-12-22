#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{self, Write},
    process::{Command, Output, Stdio},
};

const ARCHIVE: &[u8] =
    b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x2b\xae\xcc\x2b\xc9\x48\x2d\xc9\x4c\x56\x28\x28\x4a\x2d\xcb\x4c\x2d\xe7\x02\x00\xe7\xb3\x2d\xbd\x12\x00\x00\x00";

fn invoke(args: &[&str], input: &[u8], output: Stdio) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ds-preview-verify"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(output)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn refused(out: Output) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"preview_refused\"}\n");
}

#[test]
fn releases_the_authenticated_bytes_and_enforces_the_trusted_key_and_release_floor() {
    let described = invoke(&["describe", "19"], ARCHIVE, Stdio::piped());
    assert!(described.status.success(), "{:?}", described.stderr);
    assert!(described.stderr.is_empty());
    let statement: Value = serde_json::from_slice(&described.stdout).unwrap();
    assert_eq!(statement["sequence"], 19);
    assert_eq!(statement["archive_bytes"], ARCHIVE.len());
    let signer = Ed25519KeyPair::from_seed_unchecked(&[0x42; 32]).unwrap();
    let key = [
        b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00",
        signer.public_key().as_ref(),
    ]
    .concat();
    let pin = format!("{:x}", Sha256::digest(&key));
    let signature = signer.sign(&described.stdout);
    let frame = [
        described.stdout.as_slice(),
        &key,
        signature.as_ref(),
        ARCHIVE,
    ]
    .concat();
    let verify = |pin: &str, floor: &str, frame: &[u8]| {
        invoke(&["verify", pin, floor], frame, Stdio::piped())
    };
    let restored = verify(&pin, "19", &frame);
    assert!(restored.status.success(), "{:?}", restored.stderr);
    assert_eq!(restored.stdout, ARCHIVE);
    refused(verify(&pin, "20", &frame));
    refused(verify(&pin, "019", &frame));
    refused(verify(&"0".repeat(64), "19", &frame));
    refused(verify(&pin, "19", &frame[..frame.len() - 1]));
    refused(verify(&pin, "19", &[frame.as_slice(), b"x"].concat()));
    refused(invoke(&["verify", &pin, "19"], &frame, Stdio::null()));

    let mut modified = frame.clone();
    *modified.last_mut().unwrap() ^= 1;
    refused(verify(&pin, "19", &modified));
    let new_statement = invoke(
        &["describe", "19"],
        &modified[modified.len() - ARCHIVE.len()..],
        Stdio::piped(),
    );
    assert!(new_statement.status.success());
    let replaced = [
        new_statement.stdout.as_slice(),
        &modified[described.stdout.len()..],
    ]
    .concat();
    refused(verify(&pin, "19", &replaced));

    let other_channel = String::from_utf8(described.stdout)
        .unwrap()
        .replace("local-preview", "other-channel");
    let foreign = [
        other_channel.as_bytes(),
        &key,
        signer.sign(other_channel.as_bytes()).as_ref(),
        ARCHIVE,
    ]
    .concat();
    refused(verify(&pin, "19", &foreign));
}
