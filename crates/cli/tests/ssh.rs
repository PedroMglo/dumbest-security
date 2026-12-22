#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use data_encoding::BASE64;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
};

const AT: &str = "2026-03-01T00:00:00Z";
const CLI: &str = env!("CARGO_BIN_EXE_dumbest-security");

fn blob(fields: &[&[u8]]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for field in fields {
        bytes.extend_from_slice(&u32::try_from(field.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(field);
    }
    bytes
}

fn record(kind: &str, fields: &[&[u8]]) -> String {
    let mut all = vec![kind.as_bytes()];
    all.extend_from_slice(fields);
    format!("{kind} {}", BASE64.encode(&blob(&all)))
}

fn pipe(kind: &str, query: &[&str], data: &[u8]) -> Output {
    let mut args = vec!["synthetic-ssh", AT, kind];
    args.extend_from_slice(query);
    snapshot_pipe(&args, data)
}

fn snapshot_pipe(args: &[&str], data: &[u8]) -> Output {
    let mut child = Command::new(CLI)
        .env_clear()
        .args(args)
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
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(out.stderr.is_empty());
    let text = std::str::from_utf8(&out.stdout).unwrap();
    for withheld in [
        "SYNTHETIC_",
        "synthetic-path",
        "AAAAC3NzaC1",
        "ssh-ed25519",
        "command=",
    ] {
        assert!(!text.contains(withheld));
    }
    let value: Value = serde_json::from_str(text).unwrap();
    assert_eq!(value["synthetic"], true);
    value["result"].clone()
}

#[test]
fn compares_two_tracked_captures_in_one_approved_ssh_batch() {
    use ds_domain::{graph::Node, ssh::SshSnapshot};

    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-ssh-pair-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for path in [&root, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys, source) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        source.to_str().unwrap(),
    );
    assert!(snapshot_pipe(&["init-key", keys], b"").status.success());
    let old = format!("{source}/a-synthetic-path");
    let shared = format!("{source}/b-synthetic-path");
    let new = format!("{source}/c-synthetic-path");
    let linked = format!("{source}/d-synthetic-path");
    let empty = format!("{source}/e-synthetic-path");
    let comments = format!("{source}/f-synthetic-path");
    let repeated = record("ssh-ed25519", &[&[1; 32]]);
    let old_key = record("ssh-ed25519", &[&[2; 32]]);
    let new_key = record("ssh-ed25519", &[&[3; 32]]);
    let body = format!("earlier.invalid {old_key} SYNTHETIC_OLD\n");
    fs::write(&old, &body).unwrap();
    fs::write(
        &shared,
        format!("# SYNTHETIC_COMMENT\nserver.invalid {repeated}\n"),
    )
    .unwrap();
    fs::write(
        &new,
        format!("other.invalid {new_key}\n\n@revoked server.invalid {repeated}\n"),
    )
    .unwrap();
    fs::write(&empty, b"").unwrap();
    fs::write(&comments, b"\n# SYNTHETIC_COMMENT\n").unwrap();
    let domain = "domain.synthetic";
    let scan = |run, extra: &[&str], selected: [&str; 2]| {
        let scan = [
            &["scan", "--summary"][..],
            extra,
            &["--save", db, keys, domain, run, selected[0], selected[1]],
        ]
        .concat();
        let out = snapshot_pipe(&scan, b"");
        assert!(out.status.success(), "{:?}", out.stderr);
    };
    scan("earlier", &["--record-move-evidence"], [&old, &shared]);
    scan("later", &["--record-move-evidence"], [&shared, &new]);
    scan("untracked", &[], [&shared, &new]);
    scan("empty", &["--record-move-evidence"], [&empty, &comments]);

    let at = [
        "2099-06-02T00:00:00Z",
        "2099-06-03T00:00:00Z",
        "2099-06-04T00:00:00Z",
    ];
    let compare = |runs: [&str; 2], query, first: &[&str], second: &[&str]| {
        let base = [
            "compare-occurrence-ssh",
            db,
            keys,
            domain,
            runs[0],
            at[0],
            runs[1],
            at[1],
            at[2],
            "known-hosts",
            query,
            "--",
        ];
        snapshot_pipe(&[&base[..], first, &["--"], second].concat(), b"")
    };
    let runs = ["earlier", "later"];
    let first = ["occ.00001", &shared, "occ.00000", &old];
    let second = ["occ.00001", &new, "occ.00000", &shared];
    let comparison = result(compare(runs, "comparison", &first, &second));
    assert_eq!(comparison["both"], json!(["key.00"]));
    assert_eq!(comparison["earlier_only"], json!(["key.01"]));
    assert_eq!(comparison["later_only"], json!(["key.02"]));
    let sources = comparison["recorded"]["sources"].as_array().unwrap();
    assert!(
        sources[0]["capture"]["sequence"].as_i64() < sources[1]["capture"]["sequence"].as_i64()
    );
    let entries = comparison["recorded"]["entries"].as_array().unwrap();
    assert_eq!(
        entries[0]["recorded_position"],
        json!({"ordinal":1,"line":2})
    );
    assert_eq!(
        entries[3]["recorded_position"],
        json!({"ordinal":1,"line":3})
    );
    assert_eq!(entries[3]["host_role"], "revoked");
    assert_eq!(
        entries[4]["recorded_position"],
        json!({"ordinal":0,"line":2})
    );

    let out = compare(runs, "snapshot", &first, &second);
    assert!(out.status.success());
    let withheld = String::from_utf8_lossy(&out.stdout);
    assert!(!withheld.contains(".invalid") && !withheld.contains(&repeated));
    let snapshot = SshSnapshot::decode(&out.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    let locator = format!(
        "capture.{}.occ.00000.line.2",
        sources[1]["capture"]["sequence"]
    );
    assert!(
        matches!(graph.node("entry.04"), Some(Node::Occurrence { locator_id, version_id: Some(version), .. }) if locator_id == &locator && version == "version.00")
    );
    let store = snapshot_pipe(&["put-ssh", db, keys, domain, "pair"], &out.stdout);
    assert!(store.status.success());
    let saved = snapshot_pipe(&["get-ssh", db, keys, domain, "pair"], b"");
    assert!(saved.status.success());
    assert_eq!(
        result(snapshot_pipe(
            &["from-ssh-snapshot", "comparison"],
            &saved.stdout
        )),
        comparison
    );
    let identity = result(snapshot_pipe(
        &["from-ssh-snapshot", "identity", "entry.04"],
        &saved.stdout,
    ));
    assert_eq!(identity["same_version"], json!(["entry.00", "entry.03"]));

    let emptied = result(compare(
        ["earlier", "empty"],
        "comparison",
        &first,
        &["occ.00000", &empty, "occ.00001", &comments],
    ));
    assert_eq!(emptied["earlier_only"], json!(["key.00", "key.01"]));
    assert_eq!(emptied["both"], json!([]));
    assert_eq!(emptied["later_only"], json!([]));
    assert_eq!(emptied["recorded"]["entries"].as_array().unwrap().len(), 2);
    assert_eq!(
        emptied["recorded"]["sources"][1]["files"],
        json!([{"ordinal":0,"lines":[]},{"ordinal":1,"lines":[]}])
    );

    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    refuse(compare(["later", "earlier"], "comparison", &second, &first));
    refuse(compare(
        ["earlier", "untracked"],
        "comparison",
        &first,
        &second,
    ));
    refuse(compare(
        runs,
        "comparison",
        &["occ.00000", &shared],
        &second,
    ));
    refuse(compare(
        runs,
        "comparison",
        &["occ.00001", &shared, "occ.00001", &shared],
        &second,
    ));
    refuse(snapshot_pipe(
        &[
            "__recorded-ssh-comparison-worker",
            at[2],
            "known-hosts",
            at[0],
            at[1],
            "[[0],[0]]",
            &shared,
        ],
        b"",
    ));
    fs::write(&old, body.replace("OLD", "NEW")).unwrap();
    refuse(compare(runs, "comparison", &first, &second));
    fs::hard_link(&shared, &linked).unwrap();
    scan("alias", &["--record-move-evidence"], [&new, &linked]);
    refuse(compare(
        ["earlier", "alias"],
        "comparison",
        &["occ.00001", &shared],
        &["occ.00001", &linked],
    ));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn recorded_ssh_requires_exact_versions_and_reopens_file_positions() {
    use ds_domain::{graph::Node, ssh::SshSnapshot};

    let root = Path::new(CLI)
        .parent()
        .unwrap()
        .join(format!("ds-ssh-recorded-{}", std::process::id()));
    let db = root.join("catalog");
    let keys = root.join("keys");
    let source = root.join("source");
    for path in [&root, &db, &keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, keys, source) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        source.to_str().unwrap(),
    );
    assert!(snapshot_pipe(&["init-key", keys], b"").status.success());
    let first = format!("{source}/a-synthetic-path");
    let second = format!("{source}/b-synthetic-path");
    let padded = format!("{source}/c-synthetic-path");
    let commented = format!("{source}/d-synthetic-path");
    let line = record("ssh-ed25519", &[&[1; 32]]);
    let first_body =
        format!("# SYNTHETIC_HEADER\r\n\r\nexample.invalid {line} SYNTHETIC_COMMENT\r\n");
    let second_body = format!("\n@revoked other.invalid {line}\n");
    fs::write(&first, &first_body).unwrap();
    fs::write(&second, &second_body).unwrap();
    let mut large = first_body.as_bytes().to_vec();
    large.resize(ds_pki::ssh::MAX_INPUT, b'\n');
    fs::write(&padded, large).unwrap();
    fs::write(&commented, b"# no entries\n").unwrap();

    let domain = "domain.synthetic";
    for (run, extra) in [
        ("untracked", &[][..]),
        ("captured", &["--record-move-evidence"][..]),
    ] {
        let scan = [
            &["scan", "--summary"][..],
            extra,
            &["--save", db, keys, domain, run, source],
        ]
        .concat();
        let out = snapshot_pipe(&scan, b"");
        assert!(out.status.success(), "{:?}", out.stderr);
    }
    let at = "2099-06-03T00:00:00Z";
    let observe = |run, at, query, selected: &[&str]| {
        let base = [
            "observe-occurrence-ssh",
            db,
            keys,
            domain,
            run,
            at,
            "known-hosts",
            query,
            "--",
        ];
        snapshot_pipe(&[&base[..], selected].concat(), b"")
    };
    let both = ["occ.00001", &second, "occ.00000", &first];
    let inventory = result(observe("captured", at, "inventory", &both));
    assert_eq!(inventory["recorded_capture"]["candidates"], 4);
    assert_eq!(inventory["distinct_public_keys"], 1);
    assert_eq!(
        inventory["entries"],
        json!([
            {"occurrence":"entry.00","asset":"key.00","algorithm":"ed25519","options_present":false,"host_role":"revoked","hashed_host":false,"recorded_position":{"ordinal":1,"line":2}},
            {"occurrence":"entry.01","asset":"key.00","algorithm":"ed25519","options_present":false,"host_role":"key","hashed_host":false,"recorded_position":{"ordinal":0,"line":3}}
        ])
    );
    let out = observe("captured", at, "snapshot", &both);
    assert!(out.status.success());
    let snapshot = SshSnapshot::decode(&out.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    let locator = format!(
        "capture.{}.occ.00001.line.2",
        inventory["recorded_capture"]["sequence"]
    );
    assert!(
        matches!(graph.node("entry.00"), Some(Node::Occurrence { locator_id, .. }) if locator_id == &locator)
    );

    let archive = snapshot_pipe(&["put-ssh", db, keys, domain, "ssh-review"], &out.stdout);
    assert!(archive.status.success(), "{:?}", archive.stderr);
    let recovered = snapshot_pipe(&["get-ssh", db, keys, domain, "ssh-review"], b"");
    assert!(recovered.status.success());
    assert_eq!(
        SshSnapshot::decode(&recovered.stdout).as_ref(),
        Some(&snapshot)
    );
    assert_eq!(
        result(snapshot_pipe(
            &["from-ssh-snapshot", "inventory"],
            &recovered.stdout
        )),
        inventory
    );
    let identity = result(snapshot_pipe(
        &["from-ssh-snapshot", "identity", "entry.01"],
        &recovered.stdout,
    ));
    assert_eq!(identity["same_version"], json!(["entry.00"]));

    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    refuse(observe("untracked", at, "inventory", &both));
    refuse(observe("captured", AT, "inventory", &both));
    refuse(observe("captured", at, "inventory", &["occ.00001", &first]));
    refuse(observe(
        "captured",
        at,
        "inventory",
        &["occ.00000", &first, "occ.00000", &second],
    ));
    refuse(observe(
        "captured",
        at,
        "inventory",
        &["occ.00002", &padded, "occ.00001", &second],
    ));
    refuse(observe(
        "captured",
        at,
        "inventory",
        &["occ.00003", &commented],
    ));
    refuse(snapshot_pipe(
        &["__recorded-ssh-worker", at, "known-hosts", &first],
        b"",
    ));
    fs::write(&first, first_body.replace("COMMENT", "CHANGED")).unwrap();
    refuse(observe("captured", at, "inventory", &both));
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn groups_exact_public_material_within_one_input_and_projects_lineage() {
    let first = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let second = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let line = record("ssh-ed25519", &[first.public_key_raw()]);
    let another = record("ssh-ed25519", &[second.public_key_raw()]);
    let data = format!("\n # SYNTHETIC_HEADER\n{line} SYNTHETIC_COMMENT\r\n\t{another}\nrestrict,command=\"SYNTHETIC_QUOTED \\\"text\\\"\"\t{line} SYNTHETIC_SECOND_COMMENT\n");
    let inventory = result(pipe("authorized-keys", &["inventory"], data.as_bytes()));
    assert_eq!(inventory["distinct_public_keys"], 2);
    assert_eq!(inventory["input_kind"], "authorized_keys");
    assert_eq!(
        inventory["entries"],
        json!([
            {"occurrence":"entry.00","asset":"key.00","algorithm":"ed25519","options_present":false},
            {"occurrence":"entry.01","asset":"key.01","algorithm":"ed25519","options_present":false},
            {"occurrence":"entry.02","asset":"key.00","algorithm":"ed25519","options_present":true}
        ])
    );

    let peers = result(pipe(
        "authorized-keys",
        &["identity", "entry.00"],
        data.as_bytes(),
    ));
    assert_eq!(peers["same_version"], json!(["entry.02"]));
    assert_eq!(peers["incomplete_source_coverage"], true);
    let catalog = result(pipe("authorized-keys", &["catalog"], data.as_bytes()));
    assert_eq!(catalog["observations"].as_array().unwrap().len(), 3);
    assert_eq!(
        catalog["observations"][0]["rule_id"],
        "ssh.public.v1.ed25519"
    );
    let refused = pipe("public", &["inventory"], data.as_bytes());
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());

    let path = TemporaryFile::new(data.as_bytes());
    let via_file = Command::new(CLI)
        .env_clear()
        .args(["synthetic-ssh-file", AT, "authorized-keys"])
        .arg(&path.0)
        .arg("inventory")
        .output()
        .unwrap();
    assert_eq!(result(via_file), inventory);
    let file_as_stdin = Command::new(CLI)
        .env_clear()
        .args(["synthetic-ssh", AT, "authorized-keys", "inventory"])
        .stdin(File::open(&path.0).unwrap())
        .output()
        .unwrap();
    assert_eq!(file_as_stdin.status.code(), Some(1));
    assert!(file_as_stdin.stdout.is_empty());
}

struct TemporaryFile(PathBuf);
static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

impl TemporaryFile {
    fn new(data: &[u8]) -> Self {
        let path = Path::new(CLI).parent().unwrap().join(format!(
            "synthetic-path-{}-{}",
            std::process::id(),
            FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap()
            .write_all(data)
            .unwrap();
        Self(path)
    }
}

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        fs::remove_file(&self.0).unwrap();
    }
}

#[test]
fn recognizes_public_key_families_and_rejects_malformed_or_unsupported_records() {
    let ed = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let p256 = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let p384 = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    // The RSA and P-521 fixtures exercise public wire shape only.
    let mut modulus = [0x81; 257];
    modulus[0] = 0;
    let mut p521 = [1; 67];
    p521[0] = 2;
    let records = [
        record("ssh-rsa", &[&[1, 0, 1], &modulus]),
        record("ecdsa-sha2-nistp256", &[b"nistp256", p256.public_key_raw()]),
        record("ecdsa-sha2-nistp384", &[b"nistp384", p384.public_key_raw()]),
        record("ecdsa-sha2-nistp521", &[b"nistp521", &p521]),
        record(
            "sk-ssh-ed25519@openssh.com",
            &[ed.public_key_raw(), b"ssh:SYNTHETIC_FIDO_APP"],
        ),
        record(
            "sk-ssh-ed25519@openssh.com",
            &[ed.public_key_raw(), b"ssh:SYNTHETIC_OTHER_APP"],
        ),
        record(
            "sk-ecdsa-sha2-nistp256@openssh.com",
            &[
                b"nistp256",
                p256.public_key_raw(),
                b"ssh:SYNTHETIC_FIDO_APP",
            ],
        ),
    ];
    let inventory = result(pipe(
        "public",
        &["inventory"],
        records.join("\n").as_bytes(),
    ));
    assert_eq!(inventory["distinct_public_keys"], 7);
    let expected = [
        "rsa",
        "ecdsa_p256",
        "ecdsa_p384",
        "ecdsa_p521",
        "fido_ed25519",
        "fido_ed25519",
        "fido_ecdsa_p256",
    ];
    for (entry, algorithm) in inventory["entries"]
        .as_array()
        .unwrap()
        .iter()
        .zip(expected)
    {
        assert_eq!(entry["algorithm"], algorithm);
    }

    let valid = record("ssh-ed25519", &[ed.public_key_raw()]);
    let at_limit = format!("{valid}\n").repeat(64);
    let accepted = result(pipe("public", &["inventory"], at_limit.as_bytes()));
    assert_eq!(accepted["entries"].as_array().unwrap().len(), 64);
    assert_eq!(accepted["distinct_public_keys"], 1);
    let mut invalid_length = blob(&[b"ssh-ed25519"]);
    invalid_length.extend_from_slice(&[0xff; 4]);
    let invalid = [
        "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC_INVALID\n".to_owned(),
        valid.replacen("ssh-ed25519", "ssh-rsa", 1),
        valid.replacen("ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com", 1),
        record("ecdsa-sha2-nistp256", &[b"nistp384", p256.public_key_raw()]),
        record("ssh-ed25519", &[ed.public_key_raw(), b"trailing"]),
        format!("ssh-ed25519 {}", BASE64.encode(&invalid_length)),
        format!("command=\"SYNTHETIC_UNTERMINATED {valid}"),
        format!("{valid}\n").repeat(65),
        format!("{valid} {}", "x".repeat(8192)),
        "\n".repeat(64 * 1024 + 1),
        "# SYNTHETIC_COMMENT_ONLY\n".to_owned(),
    ];
    for sample in invalid {
        let failed = pipe("authorized-keys", &["inventory"], sample.as_bytes());
        assert_eq!(failed.status.code(), Some(1));
        assert!(failed.stdout.is_empty());
        assert_eq!(failed.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn paired_ssh_reads_both_inputs_and_preserves_capture_and_identity_evidence() {
    const LATER: &str = "2026-03-02T00:00:00Z";
    const COMPARED: &str = "2026-03-03T00:00:00Z";
    let earlier_key = record("ssh-ed25519", &[&[0x41; 32]]);
    let retained = record("ssh-ed25519", &[&[0x42; 32]]);
    let later_key = record("ssh-ed25519", &[&[0x43; 32]]);
    let earlier = TemporaryFile::new(
        format!("{earlier_key}\n{retained} SYNTHETIC_OLD\n{retained} SYNTHETIC_REPEAT\n")
            .as_bytes(),
    );
    let later = TemporaryFile::new(
        format!("{later_key}\nrestrict,command=\"SYNTHETIC_OPTIONS\" {retained} SYNTHETIC_NEW\n")
            .as_bytes(),
    );
    let between = |a: &Path, b: &Path, earlier_at: &str, later_at: &str, query: &[&str]| {
        Command::new(CLI)
            .env_clear()
            .args(["synthetic-ssh-between", "authorized-keys", earlier_at])
            .arg(a)
            .arg(later_at)
            .arg(b)
            .arg(COMPARED)
            .args(query)
            .output()
            .unwrap()
    };
    let pair = |query: &[&str]| between(&earlier.0, &later.0, AT, LATER, query);
    let comparison = result(pair(&["comparison"]));
    assert_eq!(comparison["earlier_only"], json!(["key.00"]));
    assert_eq!(comparison["later_only"], json!(["key.02"]));
    assert_eq!(comparison["both"], json!(["key.01"]));
    let identity = result(pair(&["identity", "entry.01"]));
    assert_eq!(identity["same_version"], json!(["entry.02", "entry.04"]));
    assert_eq!(identity["incomplete_source_coverage"], true);
    let snapshot = pair(&["snapshot"]);
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());
    for (query, expected) in [
        ("comparison", comparison),
        ("inventory", result(pair(&["inventory"]))),
    ] {
        assert_eq!(
            result(snapshot_pipe(
                &["from-ssh-snapshot", query],
                &snapshot.stdout
            )),
            expected
        );
    }
    let catalog = result(pair(&["catalog"]));
    assert_eq!(catalog["observations"][0]["scan_run_id"], "run.ssh-earlier");
    assert_eq!(catalog["observations"][3]["scan_run_id"], "run.ssh-later");
    assert_eq!(catalog["observations"][3]["observed_at"], LATER);

    let empty = TemporaryFile::new(b"# SYNTHETIC_EMPTY\n");
    let without_keys = result(between(&earlier.0, &empty.0, AT, LATER, &["comparison"]));
    assert_eq!(without_keys["earlier_only"], json!(["key.00", "key.01"]));
    assert_eq!(without_keys["both"], json!([]));
    let long = format!("{retained}\n").repeat(64);
    let first_max = TemporaryFile::new(long.as_bytes());
    let second_max = TemporaryFile::new(long.as_bytes());
    let max = result(between(
        &first_max.0,
        &second_max.0,
        AT,
        LATER,
        &["inventory"],
    ));
    assert_eq!(max["entries"].as_array().unwrap().len(), 128);
    assert_eq!(max["distinct_public_keys"], 1);

    let malformed = TemporaryFile::new(b"ssh-ed25519 malformed\n");
    let oversized = TemporaryFile::new(&vec![b' '; 65537]);
    let beyond_limit = TemporaryFile::new(format!("{long}{retained}\n").as_bytes());
    for out in [
        between(&earlier.0, &earlier.0, AT, LATER, &["snapshot"]),
        between(
            &earlier.0,
            &later.0,
            AT,
            "2026-03-01T01:00:00+01:00",
            &["snapshot"],
        ),
        between(
            &earlier.0,
            &later.0,
            AT,
            "2026-03-04T00:00:00Z",
            &["snapshot"],
        ),
        between(&earlier.0, &malformed.0, AT, LATER, &["snapshot"]),
        between(&earlier.0, &oversized.0, AT, LATER, &["snapshot"]),
        between(&earlier.0, &beyond_limit.0, AT, LATER, &["snapshot"]),
        pair(&["comparison", "extra"]),
    ] {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn known_hosts_are_inventoried_and_compared_without_exporting_hosts_or_hashes() {
    const LATER: &str = "2026-03-02T00:00:00Z";
    const COMPARED: &str = "2026-03-03T00:00:00Z";
    let key = record("ssh-ed25519", &[&[0x41; 32]]);
    let other = record("ssh-ed25519", &[&[0x42; 32]]);
    let salt = BASE64.encode(&[0x20; 20]);
    let hash = BASE64.encode(&[0x6a; 20]);
    let hashed = format!("|1|{salt}|{hash}");
    let earlier_text = format!(
        "SYNTHETIC_HOST.invalid {key} SYNTHETIC_COMMENT\n@cert-authority\t!SYNTHETIC_EXCLUDE.invalid,*.SYNTHETIC_ZONE.invalid {other}\n"
    );
    let later_text =
        format!("@revoked {hashed} {key}\n@cert-authority [2001:db8::1]:2222 {other}\n");
    let inventory = result(pipe("known-hosts", &["inventory"], earlier_text.as_bytes()));
    assert_eq!(inventory["input_kind"], "known_hosts");
    assert_eq!(inventory["entries"][0]["host_role"], "key");
    assert_eq!(inventory["entries"][1]["host_role"], "cert_authority");
    assert_eq!(inventory["entries"][1]["hashed_host"], false);

    let earlier = TemporaryFile::new(earlier_text.as_bytes());
    let later = TemporaryFile::new(later_text.as_bytes());
    let single = pipe("known-hosts", &["snapshot"], later_text.as_bytes());
    assert!(single.status.success() && single.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&single.stdout).unwrap()["schema_version"],
        3
    );
    let snapshot = Command::new(CLI)
        .env_clear()
        .args(["synthetic-ssh-between", "known-hosts", AT])
        .arg(&earlier.0)
        .arg(LATER)
        .arg(&later.0)
        .args([COMPARED, "snapshot"])
        .output()
        .unwrap();
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());
    for output in [&single.stdout, &snapshot.stdout] {
        let text = std::str::from_utf8(output).unwrap();
        for forbidden in ["SYNTHETIC_", "2001:db8", "AAAAC3Nza", &salt, &hash] {
            assert!(!text.contains(forbidden));
        }
    }
    let pair = serde_json::from_slice::<Value>(&snapshot.stdout).unwrap();
    assert_eq!(pair["schema_version"], 4);
    let query = |args: &[&str]| result(snapshot_pipe(args, &snapshot.stdout));
    let comparison = query(&["from-ssh-snapshot", "comparison"]);
    assert_eq!(comparison["both"], json!(["key.00", "key.01"]));
    let inventory = query(&["from-ssh-snapshot", "inventory"]);
    assert_eq!(inventory["entries"][2]["host_role"], "revoked");
    assert_eq!(inventory["entries"][2]["hashed_host"], true);
    assert_eq!(inventory["entries"][2]["capture"], "later");
    let history = query(&["from-ssh-snapshot", "identity", "entry.02"]);
    assert_eq!(history["same_version"], json!(["entry.00"]));
    assert_eq!(history["incomplete_source_coverage"], true);

    let format = Command::new(CLI)
        .env_clear()
        .arg("synthetic-format-file")
        .arg(&later.0)
        .args(["--snapshot", LATER])
        .output()
        .unwrap();
    assert!(format.status.success() && format.stderr.is_empty());
    let detection: Value = serde_json::from_slice(&format.stdout).unwrap();
    assert_eq!(detection["samples"], json!([["ssh_known_hosts", false]]));

    for invalid in [
        format!("@unknown host.invalid {key}"),
        format!("@revoked @cert-authority host.invalid {key}"),
        format!("[host.invalid]:0 {key}"),
        format!("host.invalid, {key}"),
        format!("|2|{salt}|{hash} {key}"),
        format!("|1|{salt}|broken {key}"),
        format!("{hashed},host.invalid {key}"),
        format!("{earlier_text}{key}"),
    ] {
        let refused = pipe("known-hosts", &["snapshot"], invalid.as_bytes());
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}
