#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use data_encoding::BASE64;
use serde_json::{json, Value};
use std::{
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");
const AT: &str = "2026-03-01T00:00:00Z";
const CREATED: u32 = 1_700_000_000;
const BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const BYTES: &[u8] = b"SYNTHETIC_OPENPGP_USER_ID";

fn packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut output = vec![0xc0 | tag];
    match body.len() {
        len @ 0..=191 => output.push(len as u8),
        len @ 192..=8383 => {
            let [high, low] = ((len - 192) as u16).to_be_bytes();
            output.extend([192 + high, low]);
        }
        len => {
            output.push(255);
            output.extend((len as u32).to_be_bytes());
        }
    }
    output.extend_from_slice(body);
    output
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

fn rsa() -> Vec<u8> {
    key(4, 1, &[0, 16, 0x99, 0x33, 0, 2, 3])
}

fn legacy_curve(algorithm: u8, oid: &[u8], point: &[u8]) -> Vec<u8> {
    let mut material = vec![oid.len() as u8];
    material.extend_from_slice(oid);
    let bits = (point.len() * 8 - point[0].leading_zeros() as usize) as u16;
    material.extend(bits.to_be_bytes());
    material.extend_from_slice(point);
    if algorithm == 18 {
        material.extend([3, 1, 8, 7]);
    }
    key(4, algorithm, &material)
}

fn armor(binary: &[u8], crc: &str, newline: &str) -> String {
    let mut lines = vec![
        BEGIN.to_owned(),
        "Comment: SYNTHETIC_ARMOR_HEADER".to_owned(),
        String::new(),
    ];
    let encoded = BASE64.encode(binary);
    lines.extend(
        encoded
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap().to_owned()),
    );
    if !crc.is_empty() {
        lines.push(crc.to_owned());
    }
    lines.push(END.to_owned());
    lines.push(String::new());
    lines.join(newline)
}

fn pipe(query: &[&str], data: &[u8]) -> Output {
    via_pipe(
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-openpgp", AT])
            .args(query),
        data,
    )
}

fn via_pipe(command: &mut Command, data: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(data) {
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn result(out: Output) -> Value {
    assert!(out.status.success(), "{out:?}");
    assert!(out.stderr.is_empty());
    let text = std::str::from_utf8(&out.stdout).unwrap();
    assert!(!text.contains("SYNTHETIC_"));
    let decoded: Value = serde_json::from_str(text).unwrap();
    assert_eq!(decoded["synthetic"], true);
    decoded["result"].clone()
}

fn refused(out: Output) {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
}

#[test]
fn groups_identical_public_bodies_in_binary_and_armored_exports() {
    let primary = rsa();
    let mut bytes = vec![0x98, primary.len() as u8];
    bytes.extend_from_slice(&primary);
    bytes.extend(packet(13, BYTES));
    bytes.extend(packet(2, b"SYNTHETIC_OPAQUE_SIGNATURE"));
    bytes.extend(packet(14, &key(6, 25, &[0x35; 32])));
    bytes.extend(packet(6, &primary));
    bytes.extend(packet(6, &key(6, 27, &[0x36; 32])));
    let expected = json!([
        {"occurrence":"entry.00","asset":"key.00","packet":0,"role":"primary","version":4,"algorithm":"rsa","created_unix_seconds":CREATED},
        {"occurrence":"entry.01","asset":"key.01","packet":3,"role":"subkey","version":6,"algorithm":"x25519","created_unix_seconds":CREATED},
        {"occurrence":"entry.02","asset":"key.00","packet":4,"role":"primary","version":4,"algorithm":"rsa","created_unix_seconds":CREATED},
        {"occurrence":"entry.03","asset":"key.02","packet":5,"role":"primary","version":6,"algorithm":"ed25519","created_unix_seconds":CREATED}
    ]);
    let armored = armor(&bytes, "=abcd", "\r\n");
    let no_crc = armor(&bytes, "", "\n");
    for (encoding, input) in [
        ("binary", bytes.as_slice()),
        ("armor", armored.as_bytes()),
        ("armor", no_crc.as_bytes()),
    ] {
        let inventory = result(pipe(&["inventory"], input));
        assert_eq!(inventory["encoding"], encoding);
        assert_eq!(inventory["distinct_public_keys"], 3);
        assert_eq!(inventory["entries"], expected);
        let same = result(pipe(&["identity", "entry.00"], input));
        assert_eq!(same["same_version"], json!(["entry.02"]));
        assert_eq!(same["incomplete_source_coverage"], true);
        let catalog = result(pipe(&["catalog"], input));
        assert_eq!(catalog["runs"][0]["coverage"], "partial");
        assert_eq!(catalog["observations"].as_array().unwrap().len(), 4);
        assert_eq!(
            catalog["observations"][1]["rule_id"],
            "openpgp.public.v1.subkey"
        );
    }
    refused(pipe(&["inventory", "extra"], &bytes));
}

#[test]
fn accepts_public_curve_layouts_and_refuses_malformed_or_secret_packets() {
    let shipped = result(pipe(
        &["inventory"],
        include_bytes!("../../../fixtures/openpgp-public-v1.asc"),
    ));
    assert_eq!(shipped["distinct_public_keys"], 2);
    assert_eq!(shipped["entries"][0]["algorithm"], "legacy_ed25519");
    assert_eq!(shipped["entries"][1]["algorithm"], "ecdh");
    let mut ed = [0x55; 33];
    ed[0] = 0x40;
    let mut p256 = [0x22; 65];
    p256[0] = 4;
    let mut bytes = packet(
        6,
        &legacy_curve(22, b"\x2b\x06\x01\x04\x01\xda\x47\x0f\x01", &ed),
    );
    bytes.extend(packet(
        14,
        &legacy_curve(18, b"\x2b\x06\x01\x04\x01\x97\x55\x01\x05\x01", &ed),
    ));
    bytes.extend(packet(
        6,
        &legacy_curve(19, b"\x2a\x86\x48\xce\x3d\x03\x01\x07", &p256),
    ));
    bytes.extend(packet(14, &key(6, 26, &[0x35; 56])));
    bytes.extend(packet(6, &key(6, 28, &[0x38; 57])));
    let inventory = result(pipe(&["inventory"], &bytes));
    assert_eq!(
        inventory["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["algorithm"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["legacy_ed25519", "ecdh", "ecdsa", "x448", "ed448"]
    );

    let good = packet(6, &rsa());
    for size in 0..good.len() {
        refused(pipe(&["inventory"], &good[..size]));
    }
    let mut wrong_length = key(6, 27, &[0x22; 32]);
    wrong_length[9] += 1;
    let mut tail = rsa();
    tail.extend(BYTES);
    for invalid in [
        packet(6, &wrong_length),
        packet(6, &key(6, 27, &[0x22; 31])),
        packet(6, &key(4, 27, &[0x22; 32])),
        packet(6, &key(6, 25, &[0x22; 32])),
        packet(6, &key(4, 1, &[0, 15, 0x99, 0x33, 0, 2, 3])),
        packet(6, &key(4, 1, &[0, 0, 0, 2, 3])),
        packet(6, &key(4, 99, b"SYNTHETIC_UNKNOWN_ALGORITHM")),
        packet(6, &legacy_curve(22, &[1, 2, 3], &ed)),
        packet(6, &tail),
        packet(5, &tail),
        [good.clone(), packet(7, &tail)].concat(),
        [good.clone(), packet(8, b"SYNTHETIC_COMPRESSED")].concat(),
        [good.clone(), packet(13, b"")].concat(),
        packet(14, &rsa()),
        vec![0xc6, 224, 4, 0],
        vec![0x9b, 4, 0],
        vec![0xc6, 255, 255, 255, 255, 255, 4],
    ] {
        refused(pipe(&["inventory"], &invalid));
    }
    let accepted_armor = armor(&good, "", "\n");
    let split_padding = format!(
        "{BEGIN}\n\n{}\n{}\n{END}\n",
        BASE64.encode(&good[..5]),
        BASE64.encode(&good[5..])
    );
    for malformed in [
        accepted_armor.replace("PUBLIC", "PRIVATE"),
        accepted_armor.replace(END, "-----END PGP MESSAGE-----"),
        accepted_armor.replace("\n\n", "\n"),
        format!("{accepted_armor}{accepted_armor}"),
        armor(&[good.clone(), packet(5, &tail)].concat(), "", "\n"),
        armor(&good, "=ab==", "\n"),
        armor(&good, "=abc!", "\n"),
        split_padding,
    ] {
        refused(pipe(&["inventory"], malformed.as_bytes()));
    }
}

#[test]
fn bounds_packets_and_reuses_the_pinned_worker_for_extensionless_files() {
    let key = packet(6, &rsa());
    let public = armor(&key, "", "\n");
    let fixture = std::env::current_exe().unwrap();
    let dir = FixtureDir(
        fixture
            .parent()
            .unwrap()
            .join(format!("openpgp-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let sample = dir.0.join("SYNTHETIC_EXTENSIONLESS");
    fs::write(&sample, &public).unwrap();
    let file = |path: &Path| {
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-openpgp-file", AT])
            .arg(path)
            .arg("inventory")
            .output()
            .unwrap()
    };
    assert_eq!(
        result(file(&sample)),
        result(pipe(&["inventory"], public.as_bytes()))
    );
    let alias = dir.0.join("alias");
    symlink(&sample, &alias).unwrap();
    refused(file(&alias));
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&sample, &alias).unwrap();
    refused(file(&sample));

    let max = key.repeat(64);
    assert_eq!(
        result(pipe(&["inventory"], &max))["entries"]
            .as_array()
            .unwrap()
            .len(),
        64
    );
    refused(pipe(&["inventory"], &key.repeat(65)));
    let full = [key.clone(), packet(13, b"x").repeat(255)].concat();
    assert_eq!(
        result(pipe(&["inventory"], &full))["distinct_public_keys"],
        1
    );
    refused(pipe(&["inventory"], &[full, packet(13, b"x")].concat()));
    let input_limit = ds_pki::openpgp::MAX_INPUT;
    let full = [
        key.clone(),
        packet(17, &vec![b'x'; input_limit - key.len() - 6]),
    ]
    .concat();
    assert_eq!(full.len(), input_limit);
    assert_eq!(
        result(pipe(&["inventory"], &full))["distinct_public_keys"],
        1
    );
    refused(pipe(&["inventory"], &[full, vec![b'x']].concat()));
}

struct FixtureDir(PathBuf);

#[test]
fn archives_ownertrust_from_a_tracked_scan_and_replays_after_the_export_changes() {
    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ownertrust-archive-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let root = FixtureDir(root);
    let [db, keys, files] = ["catalog", "keys", "inputs"].map(|name| root.0.join(name));
    for path in [&db, &keys, &files] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, files] = [&db, &keys, &files].map(|path| path.to_str().unwrap());
    let keyring = Path::new(files).join("a-keyring.kbx");
    let export = Path::new(files).join("b-ownertrust.txt");
    fs::write(
        &keyring,
        include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx"),
    )
    .unwrap();
    fs::write(
        &export,
        include_bytes!("../../../fixtures/gnupg-ownertrust-v1.txt"),
    )
    .unwrap();
    let run =
        |args: &[&str], input: &[u8]| via_pipe(Command::new(CLI).env_clear().args(args), input);
    let init = run(&["init-key", keys], b"");
    assert!(
        init.status.success(),
        "fixture key initialization failed: {init:?}"
    );
    let common = [db, keys, "domain.synthetic"];
    let scan = run(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &common,
            &["scan", "--", files],
        ]
        .concat(),
        b"",
    );
    assert!(scan.status.success(), "{scan:?}");
    let observe = |key_position, export_position| {
        run(
            &[
                &["observe-occurrence-gnupg-ownertrust"][..],
                &common,
                &[
                    "scan",
                    "2099-06-03T00:00:00Z",
                    "review",
                    "--",
                    key_position,
                    keyring.to_str().unwrap(),
                    export_position,
                    export.to_str().unwrap(),
                ],
            ]
            .concat(),
            b"",
        )
    };
    let refuse = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    refuse(observe("occ.00001", "occ.00000"));
    let report = result(observe("occ.00000", "occ.00001"));
    assert_eq!(report["sources"]["keyring_ordinal"], 0);
    assert_eq!(report["sources"]["export_ordinal"], 1);
    assert_eq!(report["assignments"][0]["disabled"], true);
    assert_eq!(result(observe("occ.00000", "occ.00001")), report);

    let later_export = Path::new(files).join("c-ownertrust.txt");
    let changed = include_str!("../../../fixtures/gnupg-ownertrust-v1.txt").replace(":134:", ":5:");
    fs::write(&later_export, changed).unwrap();
    let scan = run(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &common,
            &["later-scan", "--", files],
        ]
        .concat(),
        b"",
    );
    assert!(scan.status.success(), "{scan:?}");
    let compare = |mode: &[&str]| {
        run(
            &[
                &["compare-occurrence-gnupg-ownertrust"][..],
                &common,
                &[
                    "scan",
                    "2099-06-03T00:00:00Z",
                    "later-scan",
                    "2099-06-04T00:00:00Z",
                    "2099-06-05T00:00:00Z",
                ],
                mode,
                &[
                    "--",
                    "occ.00000",
                    keyring.to_str().unwrap(),
                    "occ.00001",
                    export.to_str().unwrap(),
                    "--",
                    "occ.00000",
                    keyring.to_str().unwrap(),
                    "occ.00002",
                    later_export.to_str().unwrap(),
                ],
            ]
            .concat(),
            b"",
        )
    };
    let comparison = result(compare(&["report"]));
    assert_eq!(comparison["changes"][0]["outcome"], "changed");
    assert_eq!(comparison["earlier"]["sources"]["export_ordinal"], 1);
    assert_eq!(comparison["later"]["sources"]["export_ordinal"], 2);
    let snapshot = compare(&["snapshot"]);
    assert!(snapshot.status.success(), "{snapshot:?}");
    assert_eq!(
        result(run(
            &["from-gnupg-ownertrust-comparison", "report"],
            &snapshot.stdout
        )),
        comparison
    );
    for _ in 0..2 {
        assert_eq!(result(compare(&["save", "trust-comparison"])), comparison);
    }
    let list = run(
        &[&["list-gnupg-ownertrust-comparisons"][..], &common].concat(),
        b"",
    );
    assert!(list.status.success(), "{list:?}");
    let page: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(page["runs"][0]["run"], "trust-comparison");
    assert_eq!(page["runs"][0]["changed"], 1);
    assert!(page["next_after"].is_null());

    fs::write(&export, b"# changed synthetic export\n").unwrap();
    refuse(observe("occ.00000", "occ.00001"));
    refuse(compare(&["snapshot"]));
    refuse(compare(&["save", "another-comparison"]));
    let get_comparison = |archive, mode| {
        run(
            &[
                &["get-gnupg-ownertrust-comparison"][..],
                &common,
                &[archive, mode],
            ]
            .concat(),
            b"",
        )
    };
    refuse(get_comparison("another-comparison", "report"));
    assert_eq!(
        result(get_comparison("trust-comparison", "report")),
        comparison
    );
    let reopened = get_comparison("trust-comparison", "snapshot");
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(reopened.stdout, snapshot.stdout);
    let get = |mode| {
        run(
            &[&["get-gnupg-ownertrust"][..], &common, &["review", mode]].concat(),
            b"",
        )
    };
    assert_eq!(result(get("report")), report);
    let archived = get("snapshot");
    assert!(archived.status.success(), "{archived:?}");
    assert_eq!(
        result(run(&["from-gnupg-ownertrust", "report"], &archived.stdout)),
        report
    );
}

#[test]
fn evaluates_declared_workloads_at_recorded_openpgp_packet_positions() {
    const AT: &str = "2099-06-03T00:00:00Z";
    const EFFECTIVE: &str = "2099-06-02T00:00:00Z";
    const LATER: &str = "2099-06-04T00:00:00Z";
    let root = FixtureDir(
        Path::new(CLI)
            .parent()
            .unwrap()
            .join(format!("openpgp-workloads-{}", std::process::id())),
    );
    let [db, keys, source] = ["catalog", "keys", "files"].map(|name| root.0.join(name));
    for path in [&root.0, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, source] = [&db, &keys, &source].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic", "workload-scan"];
    let run =
        |args: &[&str], input: &[u8]| via_pipe(Command::new(CLI).env_clear().args(args), input);
    let success = |out: Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("SYNTHETIC_"));
        out.stdout
    };
    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    success(run(&["init-key", keys], b""));
    let shared = packet(6, &rsa());
    let mut distinct = shared.clone();
    *distinct.last_mut().unwrap() = 2;
    let armored = armor(&[shared.clone(), distinct].concat(), "", "\n");
    let empty = &include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx")[..32];
    let [first, second, empty_keybox, _] = [
        ("a-SYNTHETIC_binary", shared.as_slice()),
        ("b-SYNTHETIC_armor", armored.as_bytes()),
        ("c-SYNTHETIC_keybox", empty),
        ("d-SYNTHETIC_unselected", shared.as_slice()),
    ]
    .map(|(name, bytes)| {
        let path = Path::new(source).join(name);
        fs::write(&path, bytes).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    success(run(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &["--", source],
        ]
        .concat(),
        b"",
    ));
    let selections = [
        "occ.00000",
        &first,
        "occ.00001",
        &second,
        "occ.00002",
        &empty_keybox,
    ];
    let observe = |mode: &str, flags: &[&str], selections: &[&str]| {
        run(
            &[
                &["observe-occurrence-openpgp"][..],
                &scope,
                &[AT, mode],
                flags,
                &["--"],
                selections,
            ]
            .concat(),
            b"",
        )
    };
    let review = |flags: &[&str]| result(observe("workload-report", flags, &selections));
    let empty_snapshot = success(observe("workload-snapshot", &[], &selections));
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declaration = |workload, position, learned, starts, ends| {
        json!({
            "workload": workload,
            "occurrence": position,
            "observed_ns": ns(learned),
            "valid_from_ns": ns(starts),
            "valid_to_ns": ends,
        })
    };
    let declarations = json!([
        declaration(7, 0, AT, EFFECTIVE, None),
        declaration(8, 0, AT, EFFECTIVE, Some(ns(AT))),
        declaration(10, 0, LATER, EFFECTIVE, None),
        declaration(7, 1, AT, AT, None),
        declaration(9, 1, AT, AT, None),
        declaration(12, 1, AT, LATER, None),
        declaration(14, 2, AT, AT, None),
        declaration(15, 3, AT, AT, None),
    ]);
    let references = success(run(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    success(run(&[&["put-lineage"][..], &scope].concat(), &references));

    assert_eq!(
        success(observe(
            "workload-snapshot",
            &["--references-through", "0"],
            &selections
        )),
        empty_snapshot
    );
    let current = review(&[]);
    assert_eq!(current["references_through"], 1);
    assert_eq!(
        current["reference_coverage"],
        json!({"receipt":1,"declared":8})
    );
    assert_eq!(current["key_usage_unverified"], true);
    assert_eq!(
        current["potential_workloads_by_key"],
        json!({"key.00":[7,9],"key.01":[7,9]})
    );
    assert_eq!(current["files"][0]["declared_after_known_at"], 1);
    assert_eq!(current["files"][0]["declarations"]["ended"], 1);
    assert_eq!(current["files"][1]["declarations"]["not_yet_effective"], 1);
    assert_eq!(current["files"][1]["entries"][1]["packet"], 1);
    assert_eq!(current["files"][2]["entries"], json!([]));
    assert_eq!(
        current["files"][2]["declarations"]["active"][0]["workload"],
        14
    );
    assert_eq!(
        review(&["--known-at", LATER, "--as-of", EFFECTIVE])["potential_workloads_by_key"],
        json!({"key.00":[7,8,10],"key.01":[]})
    );
    refuse(observe(
        "workload-report",
        &["--known-at", EFFECTIVE],
        &selections,
    ));
    refuse(observe(
        "workload-report",
        &["--references-through", "2"],
        &selections,
    ));
    refuse(observe("workload-report", &[], &["occ.00001", &first]));

    let snapshot = success(observe("workload-snapshot", &[], &selections));
    let source = success(observe("source", &["71"], &selections));
    let source = ds_domain::openpgp::workloads::transfer::Source::decode(&source).unwrap();
    assert_eq!(source.scan_run(), 71);
    assert_eq!(source.scan().summary().unique_candidates, 4);
    let inventory = success(observe("snapshot", &[], &selections));
    assert_eq!(
        source.inventory().encode().unwrap(),
        &inventory[..inventory.len() - 1]
    );
    refuse(observe("source", &["0"], &selections));
    refuse(observe("source", &["71"], &["occ.00001", &first]));
    fs::write(&first, [shared.as_slice(), b"changed"].concat()).unwrap();
    refuse(observe("workload-report", &[], &selections));
    refuse(observe("source", &["71"], &selections));
    let replay = |bytes: &[u8]| run(&["from-openpgp-workload-review"], bytes);
    assert_eq!(result(replay(&snapshot)), current);
    let focus = |kind, id| run(&["from-openpgp-workload-review", kind, id], &snapshot);
    let key = result(focus("key", "key.01"));
    assert_eq!(key["focus"], json!({"kind":"key","id":"key.01"}));
    assert_eq!(key["capture"], current["capture"]);
    assert_eq!(key["files"].as_array().unwrap().len(), 1);
    assert_eq!(key["files"][0]["ordinal"], 1);
    assert_eq!(key["files"][0]["entries"].as_array().unwrap().len(), 1);
    assert_eq!(key["files"][0]["entries"][0]["packet"], 1);
    assert_eq!(key["files"][0]["declarations"].as_array().unwrap().len(), 2);
    let shared = result(focus("key", "key.00"));
    assert_eq!(shared["files"].as_array().unwrap().len(), 2);
    let workload = result(focus("workload", "7"));
    assert_eq!(workload["files"].as_array().unwrap().len(), 2);
    assert!(workload["files"].as_array().unwrap().iter().all(|file| {
        file["declarations"].as_array().unwrap().len() == 1
            && file["declarations"][0]["workload"] == 7
    }));
    let empty = result(focus("workload", "14"));
    assert_eq!(empty["files"].as_array().unwrap().len(), 1);
    assert_eq!(empty["files"][0]["ordinal"], 2);
    assert_eq!(empty["files"][0]["entries"], json!([]));
    refuse(focus("key", "key.99"));
    refuse(focus("workload", "8"));
    refuse(focus("workload", "0"));
    let mut altered: Value = serde_json::from_slice(&snapshot).unwrap();
    altered["references"]["items"][0]["occurrence"] = json!(3);
    refuse(replay(&serde_json::to_vec(&altered).unwrap()));
    altered = serde_json::from_slice(&snapshot).unwrap();
    altered["references_through"] = json!(0);
    refuse(replay(&serde_json::to_vec(&altered).unwrap()));
    altered = serde_json::from_slice(&snapshot).unwrap();
    altered["known_ns"] = json!(ns(EFFECTIVE));
    refuse(replay(&serde_json::to_vec(&altered).unwrap()));
}

#[test]
fn inventories_a_native_gnupg_keybox_without_exposing_its_indexes() {
    let native = include_bytes!("../../../fixtures/openpgp-keybox-v1.kbx");
    let parsed = result(pipe(&["inventory"], native));
    assert_eq!(
        parsed,
        json!({
            "encoding":"keybox",
            "distinct_public_keys":1,
            "entries":[{
                "occurrence":"entry.00","asset":"key.00","blob":0,"packet":0,
                "role":"primary","version":4,"algorithm":"legacy_ed25519","created_unix_seconds":CREATED
            }],
            "keybox_coverage":{"openpgp_blobs":1,"skipped_deleted_blobs":0,"skipped_x509_blobs":0}
        })
    );
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/openpgp-keybox-v1.kbx");
    let output = Command::new(CLI)
        .env_clear()
        .args(["synthetic-openpgp-file", AT])
        .arg(fixture.canonicalize().unwrap())
        .arg("inventory")
        .output()
        .unwrap();
    assert_eq!(result(output), parsed);
    let catalog = result(pipe(&["catalog"], native));
    assert_eq!(catalog["runs"][0]["source_id"], "source.openpgp-keybox");
    assert_eq!(
        catalog["observations"][0]["rule_id"],
        "openpgp.keybox.v1.primary"
    );

    let mut broken = native.to_vec();
    broken[32 + 8] = 0xff;
    refused(pipe(&["inventory"], &broken));
    let mut broken = native.to_vec();
    *broken.last_mut().unwrap() ^= 1;
    refused(pipe(&["inventory"], &broken));
}

#[test]
fn verified_openpgp_inventory_keeps_packet_positions_and_bindings_across_files() {
    use ds_domain::{graph::Node, openpgp::OpenPgpSnapshot};

    const OBSERVED: &str = "2099-06-03T00:00:00Z";
    let root = FixtureDir(
        std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("openpgp-recorded-{}", std::process::id())),
    );
    let catalog = root.0.join("catalog");
    let keys = root.0.join("keys");
    let source = root.0.join("files");
    for path in [&root.0, &catalog, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let catalog = catalog.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let scope = [catalog, keys, "domain.synthetic"];
    let run =
        |args: &[&str], input: &[u8]| via_pipe(Command::new(CLI).env_clear().args(args), input);
    assert!(run(&["init-key", keys], b"").status.success());

    let keybox = include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx");
    let primary = packet(6, &rsa());
    let binary = [primary.clone(), packet(13, BYTES)].concat();
    let armored = armor(
        &[primary.clone(), packet(6, &key(6, 27, &[0x36; 32]))].concat(),
        "",
        "\n",
    );
    let larger = [primary, packet(13, &vec![b'x'; 33_000])].concat();
    let paths = [
        ("a-SYNTHETIC_binary", binary.as_slice()),
        ("b-SYNTHETIC_armor", armored.as_bytes()),
        ("c-SYNTHETIC_keybox", keybox.as_slice()),
        ("d-SYNTHETIC_empty_keybox", &keybox[..32]),
        ("e-SYNTHETIC_private_tag", b"\xc5\x01\x00".as_slice()),
        ("f-SYNTHETIC_large", larger.as_slice()),
        ("g-SYNTHETIC_large", larger.as_slice()),
    ]
    .map(|(name, bytes)| {
        let path = source.join(name);
        fs::write(&path, bytes).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    for (name, flags) in [
        ("tracked", &["--record-move-evidence"][..]),
        ("untracked", &[][..]),
    ] {
        let out = run(
            &[
                &["scan", "--summary"][..],
                flags,
                &["--save"],
                &scope,
                &[name, source.to_str().unwrap()],
            ]
            .concat(),
            b"",
        );
        assert!(out.status.success(), "{out:?}");
    }
    let observe = |name, at, query, selected: &[&str]| {
        run(
            &[
                &["observe-occurrence-openpgp"][..],
                &scope,
                &[name, at, query, "--"],
                selected,
            ]
            .concat(),
            b"",
        )
    };
    let selected = [
        "occ.00001",
        &paths[1],
        "occ.00000",
        &paths[0],
        "occ.00002",
        &paths[2],
        "occ.00003",
        &paths[3],
    ];
    let read = |query: &[&str], bytes: &[u8]| {
        run(&[&["from-openpgp-snapshot"][..], query].concat(), bytes)
    };
    let inventory = result(observe("tracked", OBSERVED, "inventory", &selected));
    let files = inventory["files"].as_array().unwrap();
    assert_eq!(inventory["capture"]["candidates"], 7);
    assert_eq!(inventory["distinct_public_keys"], 4);
    assert_eq!(files[0]["ordinal"], 1);
    assert_eq!(files[0]["encoding"], "armor");
    assert_eq!(
        files[0]["entries"][0]["asset"],
        files[1]["entries"][0]["asset"]
    );
    assert_eq!(files[2]["ordinal"], 2);
    assert_eq!(files[2]["entries"][0]["blob"], 0);
    assert_eq!(files[2]["verified_bindings"].as_array().unwrap().len(), 1);
    assert_eq!(files[3]["ordinal"], 3);
    assert_eq!(files[3]["entries"], json!([]));
    let exported = observe("tracked", OBSERVED, "snapshot", &selected);
    assert!(exported.status.success(), "{exported:?}");
    assert!(!String::from_utf8_lossy(&exported.stdout).contains("SYNTHETIC_"));
    let snapshot = OpenPgpSnapshot::decode(&exported.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    assert!(
        matches!(graph.node("entry.02"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.1.occ.00000.packet.00")
    );
    assert!(
        matches!(graph.node("entry.03"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.1.occ.00002.blob.00.packet.00")
    );
    assert_eq!(
        result(read(&["identity", "entry.02"], &exported.stdout))["same_version"],
        json!(["entry.00"])
    );
    let bindings = result(read(&["bindings"], &exported.stdout));
    assert_eq!(
        bindings["files"][2]["verified"],
        files[2]["verified_bindings"]
    );
    assert_eq!(bindings["files"][1]["verified"], json!([]));

    assert!(run(
        &[&["put-openpgp"][..], &scope, &["archived"]].concat(),
        &exported.stdout
    )
    .status
    .success());
    let saved = run(&[&["get-openpgp"][..], &scope, &["archived"]].concat(), b"");
    assert!(saved.status.success(), "{saved:?}");
    assert_eq!(OpenPgpSnapshot::decode(&saved.stdout).unwrap(), snapshot);
    assert_eq!(result(read(&["inventory"], &saved.stdout)), inventory);

    let source_refused = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    source_refused(observe("untracked", OBSERVED, "inventory", &selected));
    source_refused(observe("tracked", AT, "inventory", &selected));
    source_refused(observe(
        "tracked",
        OBSERVED,
        "inventory",
        &["occ.00000", &paths[1]],
    ));
    source_refused(observe(
        "tracked",
        OBSERVED,
        "inventory",
        &["occ.00000", &paths[0], "occ.00000", &paths[0]],
    ));
    source_refused(observe(
        "tracked",
        OBSERVED,
        "inventory",
        &["occ.00000", &paths[0], "occ.00004", &paths[4]],
    ));
    source_refused(observe(
        "tracked",
        OBSERVED,
        "inventory",
        &["occ.00005", &paths[5], "occ.00006", &paths[6]],
    ));
    source_refused(run(
        &["__recorded-openpgp-worker", OBSERVED, &paths[0]],
        b"",
    ));
    let mut changed = binary;
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&paths[0], changed).unwrap();
    source_refused(observe("tracked", OBSERVED, "inventory", &selected));
}

#[test]
fn persists_and_reopens_a_redacted_openpgp_snapshot() {
    let raw = include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx");
    let snapshot = pipe(&["snapshot"], raw);
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());
    let value: Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(value["schema_version"], 2);
    assert_eq!(value["entries"][0]["key"], 0);
    assert_eq!(value["observed_at"], AT);
    assert!(!value.to_string().contains("SYNTHETIC_"));
    let root = FixtureDir(
        std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("openpgp-catalog-{}", std::process::id())),
    );
    let catalog = root.0.join("catalog");
    let keys = root.0.join("keys");
    for path in [&root.0, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let dirs = [catalog.to_str().unwrap(), keys.to_str().unwrap()];
    let selection = [dirs[0], dirs[1], "domain.synthetic", "keybox-01"];
    assert!(Command::new(CLI)
        .env_clear()
        .arg("init-key")
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());

    let put = |body: &[u8]| {
        via_pipe(
            Command::new(CLI)
                .env_clear()
                .arg("put-openpgp")
                .args(selection),
            body,
        )
    };
    refused(put(raw));
    let mut invalid = value.clone();
    invalid["entries"][0]["fingerprint"] = json!("SYNTHETIC_CANNOT_STORE");
    refused(put(&serde_json::to_vec(&invalid).unwrap()));
    refused(via_pipe(
        Command::new(CLI).env_clear().arg("put-openpgp").args([
            dirs[0],
            dirs[1],
            "domain.foreign",
            "keybox-01",
        ]),
        &snapshot.stdout,
    ));
    assert!(fs::read_dir(&catalog).unwrap().next().is_none());
    for _ in 0..2 {
        let out = put(&snapshot.stdout);
        assert!(out.status.success() && out.stderr.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&out.stdout).unwrap(),
            json!({"stored":true})
        );
    }
    let mut changed = value.clone();
    changed["observed_at"] = json!("2026-03-02T00:00:00Z");
    refused(put(&serde_json::to_vec(&changed).unwrap()));
    let saved = Command::new(CLI)
        .env_clear()
        .arg("get-openpgp")
        .args(selection)
        .output()
        .unwrap();
    assert!(saved.status.success() && saved.stderr.is_empty());
    assert_eq!(saved.stdout, snapshot.stdout);
    let binding = result(pipe(&["bindings"], raw));
    assert_eq!(binding["verified"].as_array().unwrap().len(), 1);
    assert_eq!(binding["verified"][0]["primary"], 0);
    assert_eq!(binding["verified"][0]["subkey"], 1);
    assert_eq!(binding["verified"][0]["created_unix_seconds"], CREATED);
    assert_eq!(binding["verified"][0]["back_signature"], false);
    for query in [
        &["inventory"][..],
        &["catalog"],
        &["identity", "entry.00"],
        &["bindings"],
        &["lineage", "version.01", "--as-of", AT],
    ] {
        let reopened = via_pipe(
            Command::new(CLI)
                .env_clear()
                .arg("from-openpgp-snapshot")
                .args(query),
            &saved.stdout,
        );
        assert_eq!(result(reopened), result(pipe(query, raw)));
    }
    let page = Command::new(CLI)
        .env_clear()
        .arg("list-openpgp")
        .args(&selection[..3])
        .output()
        .unwrap();
    assert!(page.status.success() && page.stderr.is_empty());
    let page: Value = serde_json::from_slice(&page.stdout).unwrap();
    assert_eq!(page["runs"][0]["run"], "keybox-01");
    assert_eq!(page["runs"][0]["encoding"], "keybox");
    assert_eq!(page["runs"][0]["distinct_public_keys"], 2);
    assert_eq!(page["runs"][0]["verified_bindings"], 1);
    assert_eq!(page["runs"][0]["keybox_coverage"]["openpgp_blobs"], 1);
    assert_eq!(page["next_after"], Value::Null);
    let verify = Command::new(CLI)
        .env_clear()
        .arg("verify")
        .args(&selection[..3])
        .output()
        .unwrap();
    assert!(verify.status.success() && verify.stderr.is_empty());
    let stored = fs::read(catalog.join("catalog.sqlite")).unwrap();
    assert!(!stored.starts_with(b"SQLite format 3\0"));
}

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reordered_public_export(keybox: &[u8], new_key: u8) -> Vec<u8> {
    let record = &keybox[32..];
    let offset = u32::from_be_bytes(record[8..12].try_into().unwrap()) as usize;
    let len = u32::from_be_bytes(record[12..16].try_into().unwrap()) as usize;
    let mut remaining = &record[offset..offset + len];
    let mut export = packet(6, &key(6, 27, &[new_key; 32]));
    export.extend(packet(13, BYTES));
    let mut after_subkey = false;
    while !remaining.is_empty() {
        let (parsed, rest) = ds_domain::formats::openpgp::packet(remaining).unwrap();
        after_subkey |= parsed.tag == 14;
        if parsed.tag != 12 && (parsed.tag != 2 || !after_subkey) {
            export.extend_from_slice(&remaining[..remaining.len() - rest.len()]);
        }
        remaining = rest;
    }
    export
}

#[test]
fn compares_two_tracked_openpgp_captures_with_exact_public_keys() {
    use ds_domain::{graph::Node, openpgp::OpenPgpSnapshot};

    const KEYBOX: &[u8] = include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx");
    const EARLIER: &str = "2099-06-02T00:00:00Z";
    const LATER: &str = "2099-06-03T00:00:00Z";
    const COMPARED: &str = "2099-06-04T00:00:00Z";
    let root = FixtureDir(
        Path::new(CLI)
            .parent()
            .unwrap()
            .join(format!("openpgp-recorded-pair-{}", std::process::id())),
    );
    let db = root.0.join("catalog");
    let keys = root.0.join("keys");
    let source = root.0.join("files");
    for path in [&root.0, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let run =
        |args: &[&str], input: &[u8]| via_pipe(Command::new(CLI).env_clear().args(args), input);
    assert!(run(&["init-key", scope[1]], b"").status.success());
    let [keybox, old, shared, armor_path, empty, with_deleted] = ["a", "b", "c", "d", "e", "z"]
        .map(|name| {
            source
                .join(format!("{name}-SYNTHETIC_source"))
                .into_os_string()
                .into_string()
                .unwrap()
        });
    let old_body = packet(6, &key(6, 27, &[0x60; 32]));
    fs::write(&keybox, KEYBOX).unwrap();
    fs::write(&old, &old_body).unwrap();
    fs::write(&shared, packet(6, &key(6, 27, &[0x62; 32]))).unwrap();
    fs::write(&with_deleted, [KEYBOX, &[0, 0, 0, 5, 0]].concat()).unwrap();
    let scan = |name, paths: &[&str], options: &[&str]| {
        run(
            &[
                &["scan", "--summary"][..],
                options,
                &["--save"],
                &scope,
                &[name, "--"],
                paths,
            ]
            .concat(),
            b"",
        )
    };
    let first = scan(
        "first",
        &[&keybox, &old, &shared, &with_deleted],
        &["--record-move-evidence"],
    );
    assert!(first.status.success(), "{first:?}");
    fs::write(
        &armor_path,
        armor(&reordered_public_export(KEYBOX, 0x61), "", "\n"),
    )
    .unwrap();
    fs::write(&empty, &KEYBOX[..32]).unwrap();
    for (name, flags) in [
        ("second", &["--record-move-evidence"][..]),
        ("untracked", &[][..]),
    ] {
        let scan = scan(name, &[&shared, &armor_path, &empty], flags);
        assert!(scan.status.success(), "{scan:?}");
    }
    let earlier = [
        "occ.00000",
        &keybox,
        "occ.00001",
        &old,
        "occ.00002",
        &shared,
    ];
    let later = [
        "occ.00000",
        &shared,
        "occ.00001",
        &armor_path,
        "occ.00002",
        &empty,
    ];
    let compare = |first, second, earlier_at, later_at, query, a: &[&str], b: &[&str]| {
        run(
            &[
                &["compare-occurrence-openpgp"][..],
                &scope,
                &[first, earlier_at, second, later_at, COMPARED, query, "--"],
                a,
                &["--"],
                b,
            ]
            .concat(),
            b"",
        )
    };
    let direct = result(compare(
        "first",
        "second",
        EARLIER,
        LATER,
        "comparison",
        &earlier,
        &later,
    ));
    assert_eq!(direct["both"], json!(["key.00", "key.01", "key.03"]));
    assert_eq!(direct["earlier_only"], json!(["key.02"]));
    assert_eq!(direct["later_only"], json!(["key.04"]));
    assert_eq!(direct["earlier_verified_bindings"], 1);
    assert_eq!(direct["later_verified_bindings"], 0);
    let export = compare(
        "first", "second", EARLIER, LATER, "snapshot", &earlier, &later,
    );
    assert!(export.status.success(), "{export:?}");
    assert!(!String::from_utf8_lossy(&export.stdout).contains("SYNTHETIC_"));
    let snapshot = OpenPgpSnapshot::decode(&export.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    assert!(
        matches!(graph.node("entry.00"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.1.occ.00000.blob.00.packet.00")
    );
    assert!(
        matches!(graph.node("entry.04"), Some(Node::Occurrence { locator_id, .. }) if locator_id == "capture.2.occ.00000.packet.00")
    );
    assert_eq!(graph.graph().relationships.len(), 1);
    assert_eq!(graph.graph().relationships[0].observed_at, EARLIER);
    let saved = run(
        &[&["put-openpgp"][..], &scope, &["recorded-pair"]].concat(),
        &export.stdout,
    );
    assert!(saved.status.success(), "{saved:?}");
    let reopened = run(
        &[&["get-openpgp"][..], &scope, &["recorded-pair"]].concat(),
        b"",
    );
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(OpenPgpSnapshot::decode(&reopened.stdout).unwrap(), snapshot);
    let read = |query: &[&str]| {
        result(run(
            &[&["from-openpgp-snapshot"][..], query].concat(),
            &reopened.stdout,
        ))
    };
    assert_eq!(read(&["comparison"]), direct);
    let inventory = read(&["inventory"]);
    assert_eq!(inventory["earlier"]["capture"]["candidates"], 4);
    assert_eq!(inventory["later"]["files"][2]["entries"], json!([]));
    assert_eq!(
        inventory["later"]["files"][1]["entries"][1]["asset"],
        "key.00"
    );
    let bindings = read(&["bindings"]);
    assert_eq!(
        bindings["earlier"]["files"][0]["verified"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(bindings["later"]["files"][1]["verified"], json!([]));
    assert_eq!(
        read(&["identity", "entry.06"])["same_version"],
        json!(["entry.00"])
    );

    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declaration = |workload, ordinal, observed, ends| {
        json!({
            "workload": workload,
            "occurrence": ordinal,
            "observed_ns": ns(observed),
            "valid_from_ns": ns(EARLIER),
            "valid_to_ns": ends,
        })
    };
    for (name, declarations) in [
        (
            "first",
            json!([
                declaration(7, 0, EARLIER, None),
                declaration(7, 1, EARLIER, None),
                declaration(9, 2, EARLIER, None),
                declaration(11, 1, EARLIER, None),
                declaration(41, 2, EARLIER, None),
                declaration(13, 3, EARLIER, None),
            ]),
        ),
        (
            "second",
            json!([
                declaration(10, 0, LATER, Some(ns(LATER))),
                declaration(41, 0, LATER, None),
                declaration(19, 1, LATER, None),
                declaration(23, 1, COMPARED, None),
                declaration(12, 2, LATER, None),
            ]),
        ),
    ] {
        let lineage = run(
            &[&["lineage-snapshot"][..], &scope, &[name]].concat(),
            &serde_json::to_vec(&declarations).unwrap(),
        );
        assert!(lineage.status.success(), "{lineage:?}");
        let stored = run(
            &[&["put-lineage"][..], &scope, &[name]].concat(),
            &lineage.stdout,
        );
        assert!(stored.status.success(), "{stored:?}");
    }
    let review = |name, observed, dates: &[&str], positions: &[&str]| {
        let out = run(
            &[
                &["observe-occurrence-openpgp"][..],
                &scope,
                &[name, observed, "workload-snapshot"],
                dates,
                &["--"],
                positions,
            ]
            .concat(),
            b"",
        );
        assert!(out.status.success(), "{out:?}");
        out.stdout
    };
    let earlier_review = review("first", EARLIER, &[], &earlier);
    let later_review = review("second", LATER, &[], &later);
    let alignment = br#"{"workloads":[{"earlier":11,"later":12},{"earlier":7,"later":19},{"earlier":9,"later":10}]}"#;
    let workload_comparison = |flags: &[&str], a: &[u8], b: &[u8], alignment: &[u8]| {
        run(
            &[&["compare-openpgp-workload-reviews"][..], flags].concat(),
            &[reopened.stdout.as_slice(), a, b, alignment].concat(),
        )
    };
    let compare_report = result(workload_comparison(
        &[],
        &earlier_review,
        &later_review,
        alignment,
    ));
    let rows = compare_report["workloads"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(compare_report["earlier"]["unselected_declarations"], 1);
    assert_eq!(rows[0]["outcome"], "compared");
    assert_eq!(rows[0]["shared_keys"], json!(["key.00", "key.01"]));
    assert_eq!(
        rows[0]["differences"],
        json!({"earlier_only":["key.02"],"later_only":["key.04"]})
    );
    assert_eq!(rows[1]["outcome"], "inconclusive");
    assert_eq!(rows[1]["later"]["ended"], 1);
    assert_eq!(rows[1]["differences"], Value::Null);
    assert_eq!(rows[2]["outcome"], "compared");
    assert_eq!(rows[2]["later"]["active_files"][0]["occurrence"], 2);
    assert_eq!(
        rows[2]["differences"],
        json!({"earlier_only":["key.02"],"later_only":[]})
    );
    assert_eq!(rows[3]["outcome"], "unpaired_earlier");
    assert_eq!(rows[3]["earlier"]["workload"], 41);
    assert_eq!(rows[4]["outcome"], "unpaired_later");
    assert_eq!(rows[4]["later"]["workload"], 41);
    assert_eq!(
        compare_report["later"]["inventory"]["files"][1]["entries"][1]["occurrence"],
        "entry.06"
    );
    let portable = workload_comparison(&["--snapshot"], &earlier_review, &later_review, alignment);
    assert!(portable.status.success(), "{portable:?}");
    assert!(!String::from_utf8_lossy(&portable.stdout).contains("SYNTHETIC_"));
    let archive_run = "workload-change";
    let put = [
        &["put-openpgp-workload-comparison"][..],
        &scope,
        &[archive_run],
    ]
    .concat();
    for _ in 0..2 {
        let saved = run(&put, &portable.stdout);
        assert!(saved.status.success(), "{saved:?}");
        assert_eq!(saved.stdout, b"{\"stored\":true}\n");
    }
    let conflicting = workload_comparison(
        &["--snapshot"],
        &earlier_review,
        &later_review,
        br#"{"workloads":[]}"#,
    );
    assert!(conflicting.status.success(), "{conflicting:?}");
    let conflict = run(&put, &conflicting.stdout);
    assert!(
        !conflict.status.success() && conflict.stdout.is_empty(),
        "{conflict:?}"
    );
    let replay = |bytes: &[u8]| run(&["from-openpgp-workload-comparison"], bytes);
    assert_eq!(result(replay(&portable.stdout)), compare_report);
    for bad in [
        br#"{"workloads":[{"earlier":7,"later":19},{"earlier":9,"later":19}]}"#.as_slice(),
        br#"{"workloads":[{"earlier":7,"later":23}]}"#.as_slice(),
        br#"{"workloads":[[7,19]]}"#.as_slice(),
    ] {
        refuse(workload_comparison(
            &[],
            &earlier_review,
            &later_review,
            bad,
        ));
    }
    refuse(workload_comparison(
        &[],
        &later_review,
        &earlier_review,
        alignment,
    ));
    let reordered = [&earlier[2..4], &earlier[..2], &earlier[4..]].concat();
    let different_files = review("first", EARLIER, &[], &reordered);
    refuse(workload_comparison(
        &[],
        &different_files,
        &later_review,
        alignment,
    ));
    let reversed_date = review("first", EARLIER, &["--as-of", COMPARED], &earlier);
    refuse(workload_comparison(
        &[],
        &reversed_date,
        &later_review,
        alignment,
    ));
    let mut altered: Value = serde_json::from_slice(&portable.stdout).unwrap();
    altered["later"]["inventory"]["files"][1]["groups"] = json!([1, 0, 3]);
    refuse(replay(&serde_json::to_vec(&altered).unwrap()));
    let a = ["occ.00003", &with_deleted];
    let b = ["occ.00001", &armor_path];
    let partial = compare("first", "second", EARLIER, LATER, "snapshot", &a, &b);
    assert!(partial.status.success(), "{partial:?}");
    let partial = result(run(
        &["compare-openpgp-workload-reviews"],
        &[
            partial.stdout.as_slice(),
            &review("first", EARLIER, &[], &a),
            &review("second", LATER, &[], &b),
            br#"{"workloads":[{"earlier":13,"later":19}]}"#,
        ]
        .concat(),
    ));
    let inspected = &partial["workloads"][0];
    assert_eq!(inspected["outcome"], "inconclusive");
    assert_eq!(inspected["shared_keys"], json!(["key.00", "key.01"]));
    assert_eq!(inspected["differences"], Value::Null);
    assert_eq!(
        inspected["earlier"]["files_with_skipped_deleted_records"],
        json!([3])
    );

    refuse(compare(
        "first",
        "untracked",
        EARLIER,
        LATER,
        "snapshot",
        &earlier,
        &later,
    ));
    refuse(compare(
        "second",
        "first",
        EARLIER,
        LATER,
        "comparison",
        &later,
        &earlier,
    ));
    refuse(compare(
        "first",
        "second",
        LATER,
        EARLIER,
        "comparison",
        &earlier,
        &later,
    ));
    refuse(compare(
        "first",
        "second",
        EARLIER,
        LATER,
        "snapshot",
        &earlier,
        &["occ.00000", &armor_path],
    ));
    refuse(compare(
        "first",
        "second",
        EARLIER,
        LATER,
        "snapshot",
        &earlier,
        &["occ.00000", &shared, "occ.00000", &shared],
    ));
    refuse(run(
        &[
            "__recorded-openpgp-comparison-worker",
            COMPARED,
            EARLIER,
            LATER,
            "[[0],[0]]",
            &shared,
        ],
        b"",
    ));
    let mut changed = old_body;
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&old, changed).unwrap();
    assert_eq!(result(replay(&portable.stdout)), compare_report);
    let copy = root.0.join("catalog-copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    let copied = run(&[&["copy"][..], &scope, &[copy, scope[1]]].concat(), b"");
    assert!(copied.status.success(), "{copied:?}");
    let archived = run(
        &[
            "get-openpgp-workload-comparison",
            copy,
            scope[1],
            scope[2],
            archive_run,
        ],
        b"",
    );
    assert!(archived.status.success(), "{archived:?}");
    assert_eq!(result(replay(&archived.stdout)), compare_report);
    let list = run(
        &[
            "list-openpgp-workload-comparisons",
            copy,
            scope[1],
            scope[2],
        ],
        b"",
    );
    assert!(list.status.success(), "{list:?}");
    let list: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list["runs"][0]["run"], archive_run);
    assert_eq!(list["runs"][0]["aligned_workloads"], 3);
    assert_eq!(list["runs"][0]["earlier"]["reference_receipt"], 1);
    assert_eq!(list["runs"][0]["later"]["reference_receipt"], 2);
    refuse(compare(
        "first", "second", EARLIER, LATER, "snapshot", &earlier, &later,
    ));
}

#[test]
fn compares_a_keybox_with_a_reordered_export_without_inheriting_binding_evidence() {
    const KEYBOX: &[u8] = include_bytes!("../../../fixtures/openpgp-rsa-binding-v4.kbx");
    const LATER: &str = "2026-03-02T00:00:00Z";
    const COMPARED: &str = "2026-03-03T00:00:00Z";
    let root = FixtureDir(
        Path::new(CLI)
            .parent()
            .unwrap()
            .join(format!("openpgp-pair-{}", std::process::id())),
    );
    let keys = root.0.join("keys");
    let catalog = root.0.join("catalog");
    for path in [&root.0, &keys, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let earlier = root.0.join("earlier");
    let later = root.0.join("later");
    fs::write(&earlier, KEYBOX).unwrap();
    // Extract the public key block from the synthetic Keybox and prepend a
    // different primary key to change the later local key numbering.
    let export = reordered_public_export(KEYBOX, 0x61);
    fs::write(&later, armor(&export, "", "\n")).unwrap();

    let compare = |first: &Path, second: &Path, later_at: &str, query: &[&str]| {
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-openpgp-between", AT])
            .arg(first)
            .arg(later_at)
            .arg(second)
            .arg(COMPARED)
            .args(query)
            .output()
            .unwrap()
    };
    let pair = |query: &[&str]| compare(&earlier, &later, LATER, query);
    let snapshot = pair(&["snapshot"]);
    assert!(
        snapshot.status.success() && snapshot.stderr.is_empty(),
        "{snapshot:?}"
    );
    assert!(!std::str::from_utf8(&snapshot.stdout)
        .unwrap()
        .contains("SYNTHETIC_"));
    let bytes: Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(bytes["schema_version"], 3);
    assert_eq!(bytes["matches"], json!([[0, 1], [1, 2]]));
    let comparison = result(pair(&["comparison"]));
    assert_eq!(comparison["both"], json!(["key.00", "key.01"]));
    assert_eq!(comparison["later_only"], json!(["key.02"]));
    assert_eq!(comparison["earlier_verified_bindings"], 1);
    assert_eq!(comparison["later_verified_bindings"], 0);
    let bindings = result(pair(&["bindings"]));
    assert_eq!(bindings["earlier"].as_array().unwrap().len(), 1);
    assert_eq!(bindings["later"], json!([]));
    let inventory = result(pair(&["inventory"]));
    assert_eq!(inventory["earlier"]["encoding"], "keybox");
    assert_eq!(inventory["later"]["encoding"], "armor");
    assert_eq!(inventory["later"]["entries"][2]["occurrence"], "entry.04");
    assert_eq!(inventory["later"]["entries"][2]["asset"], "key.01");
    let identity = result(pair(&["identity", "entry.01"]));
    assert_eq!(identity["same_version"], json!(["entry.04"]));
    let graph = result(pair(&["catalog"]));
    let verified: Vec<_> = graph["observations"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|o| o["rule_id"] == "openpgp.binding.v1.signature")
        .collect();
    assert_eq!(verified.len(), 1);
    assert_eq!(verified[0]["scan_run_id"], "run.openpgp-earlier");
    assert_eq!(verified[0]["observed_at"], AT);

    let selection = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "public-pair",
    ];
    assert!(Command::new(CLI)
        .env_clear()
        .arg("init-key")
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());
    let saved = via_pipe(
        Command::new(CLI)
            .env_clear()
            .arg("put-openpgp")
            .args(selection),
        &snapshot.stdout,
    );
    assert!(saved.status.success() && saved.stderr.is_empty());
    let opened = Command::new(CLI)
        .env_clear()
        .arg("get-openpgp")
        .args(selection)
        .output()
        .unwrap();
    assert!(opened.status.success() && opened.stderr.is_empty());
    assert_eq!(opened.stdout, snapshot.stdout);
    for (query, expected) in [
        ("comparison", comparison),
        ("bindings", bindings),
        ("inventory", inventory),
    ] {
        let reopened = via_pipe(
            Command::new(CLI)
                .env_clear()
                .args(["from-openpgp-snapshot", query]),
            &opened.stdout,
        );
        assert_eq!(result(reopened), expected);
    }

    let malformed = root.0.join("malformed");
    fs::write(&malformed, packet(5, b"SYNTHETIC_OPAQUE_SECRET_TAG")).unwrap();
    refused(compare(&earlier, &earlier, LATER, &["snapshot"]));
    refused(compare(&earlier, &later, AT, &["snapshot"]));
    refused(compare(&earlier, &malformed, LATER, &["snapshot"]));
}
