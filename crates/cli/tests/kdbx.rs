#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const AT: &str = "2026-03-01T00:00:00Z";
const MAX_PREFIX: usize = 8192;
const AES256_CBC: &[u8] = b"\x31\xc1\xf2\xe6\xbf\x71\x43\x50\xbe\x58\x05\x21\x6a\xfc\x5a\xff";
const CHACHA20: &[u8] = b"\xd6\x03\x8a\x2b\x8b\x6f\x4c\xb5\xa5\x24\x33\x9a\x31\xdb\xb5\x9a";
const AES_KDF: &[u8] = b"\xc9\xd9\xf3\x9a\x62\x8a\x44\x60\xbf\x74\x0d\x08\xc1\x8a\x4f\xea";
const ARGON2D: &[u8] = b"\xef\x63\x6d\xdf\x8c\x29\x44\x4b\x91\xf7\xa9\xa4\x03\xe3\x0a\x0c";
const ARGON2ID: &[u8] = b"\x9e\x29\x8b\x19\x56\xdb\x47\x73\xb2\x3d\xfc\x3e\xc6\xf0\xa1\xe6";
const MARKER: &[u8; 32] = b"CANARY-SYNTHETIC-KDBX-HEADER-ABC";

fn sized(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
    output.extend_from_slice(bytes);
}

fn item(output: &mut Vec<u8>, tag: u8, key: &[u8], value: &[u8]) {
    output.push(tag);
    sized(output, key);
    sized(output, value);
}

fn dictionary(uuid: &[u8]) -> Vec<u8> {
    let mut output = b"\0\x01".to_vec();
    item(&mut output, 0x42, b"S", MARKER);
    if uuid == AES_KDF {
        item(&mut output, 5, b"R", &1000u64.to_le_bytes());
    } else {
        item(&mut output, 4, b"V", &0x13u32.to_le_bytes());
        item(&mut output, 5, b"I", &3u64.to_le_bytes());
        item(&mut output, 5, b"M", &65536u64.to_le_bytes());
        item(&mut output, 4, b"P", &2u32.to_le_bytes());
    }
    item(&mut output, 0x42, b"$UUID", uuid);
    output.push(0);
    output
}

fn field(output: &mut Vec<u8>, id: u8, value: &[u8]) {
    output.push(id);
    sized(output, value);
}

fn header(minor: u8, cipher: &[u8], iv_size: usize, kdf: &[u8]) -> Vec<u8> {
    let mut bytes = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5".to_vec();
    bytes.extend_from_slice(&[minor, 0, 4, 0]);
    field(&mut bytes, 2, cipher);
    field(&mut bytes, 3, &u32::from(minor).to_le_bytes());
    field(&mut bytes, 4, MARKER);
    field(&mut bytes, 7, &MARKER[..iv_size]);
    field(&mut bytes, 11, kdf);
    bytes
}

fn framed(mut header: Vec<u8>) -> Vec<u8> {
    field(&mut header, 0, b"\r\n\r\n");
    let digest = Sha256::digest(&header);
    header.extend_from_slice(&digest);
    header.extend_from_slice(MARKER);
    header
}

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    cmd.env_clear();
    cmd
}

fn pipe(query: &[&str], bytes: &[u8]) -> Output {
    with_pipe(cli().args(["synthetic-kdbx", AT]).args(query), bytes)
}

fn with_pipe(command: &mut Command, bytes: &[u8]) -> Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(bytes) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn accepted(output: Output) -> Value {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    serde_json::from_slice(&output.stdout).unwrap()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"query_failed\"}\n");
}

#[test]
fn recorded_vault_inventory_binds_the_exact_vault_and_unlock_file() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    const OBSERVED: &str = "2099-06-03T00:00:00Z";
    let fixture = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-recorded-{}", std::process::id())),
    );
    let db = fixture.0.join("catalog");
    let keys = fixture.0.join("catalog-keys");
    let files = fixture.0.join("source");
    for path in [&fixture.0, &db, &keys, &files] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    assert!(cli()
        .arg("init-key")
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());
    let vault = files.join("a-CANARY");
    let key = files.join("b-CANARY");
    let legacy = files.join("c-CANARY");
    let key_only = files.join("d-CANARY");
    for (path, bytes) in [
        (
            &vault,
            include_bytes!("../../../fixtures/kdbx-password-and-key-v1.kdbx").as_slice(),
        ),
        (
            &key,
            include_bytes!("../../../fixtures/kdbx-synthetic-v2.keyx").as_slice(),
        ),
        (
            &legacy,
            include_bytes!("../../../fixtures/kdbx-legacy-inventory-v1.kdbx").as_slice(),
        ),
        (
            &key_only,
            include_bytes!("../../../fixtures/kdbx-key-only-v1.kdbx").as_slice(),
        ),
    ] {
        fs::write(path, bytes).unwrap();
    }
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let save = |run, flags: &[&str]| {
        accepted(
            cli()
                .args(["scan", "--summary"])
                .args(flags)
                .arg("--save")
                .args(scope)
                .args([run, "--"])
                .arg(&files)
                .output()
                .unwrap(),
        );
    };
    save("tracked", &["--record-move-evidence"]);
    save("untracked", &[]);
    let observe = |run: &str, observed: &str, kind: &str, sources: &[&str], password: &[u8]| {
        with_pipe(
            cli()
                .arg("observe-occurrence-keepass")
                .args(scope)
                .args([run, observed, kind, "--"])
                .args(sources),
            password,
        )
    };
    let vault_path = vault.to_str().unwrap();
    let key_path = key.to_str().unwrap();
    let selected = ["occ.00000", vault_path, "occ.00001", key_path];
    let result = observe("tracked", OBSERVED, "kdbx4", &selected, PASSWORD);
    assert!(!String::from_utf8_lossy(&result.stdout).contains("SYNTHETIC vault envelope only"));
    let report = accepted(result);
    assert_eq!(report["schema_version"], 3);
    assert_eq!(report["recorded_source"]["capture"]["sequence"], 1);
    assert_eq!(report["recorded_source"]["vault_ordinal"], 0);
    assert_eq!(report["recorded_source"]["key_file_ordinal"], 1);
    let framed = serde_json::to_vec(&report).unwrap();
    let replay = |query: &[&str], bytes: &[u8]| {
        with_pipe(cli().arg("from-keepass-snapshot").args(query), bytes)
    };
    assert_eq!(
        accepted(replay(&["source"], &framed)),
        report["recorded_source"]
    );
    let lineage = accepted(replay(&["lineage", "source.keepass"], &framed)).to_string();
    assert!(lineage.contains("file.vault") && lineage.contains("file.key"));

    let legacy = accepted(observe(
        "tracked",
        OBSERVED,
        "kdbx3",
        &["occ.00002", legacy.to_str().unwrap()],
        PASSWORD,
    ));
    assert_eq!(legacy["schema_version"], 4);
    assert_eq!(legacy["integrity"], "kdbx3_plaintext_hashes");
    assert!(legacy["recorded_source"]["key_file_ordinal"].is_null());
    let key_only = accepted(observe(
        "tracked",
        OBSERVED,
        "kdbx4",
        &[
            "occ.00003",
            key_only.to_str().unwrap(),
            "occ.00001",
            key_path,
        ],
        b"",
    ));
    assert_eq!(key_only["recorded_source"]["vault_ordinal"], 3);
    assert_eq!(key_only["recorded_source"]["key_file_ordinal"], 1);

    let deny = |out: Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    deny(observe(
        "tracked",
        OBSERVED,
        "kdbx4",
        &selected,
        b"wrong synthetic password",
    ));
    deny(observe("untracked", OBSERVED, "kdbx4", &selected, PASSWORD));
    deny(observe(
        "tracked",
        "2000-01-01T00:00:00Z",
        "kdbx4",
        &selected,
        PASSWORD,
    ));
    deny(observe(
        "tracked",
        OBSERVED,
        "kdbx4",
        &["occ.00000", vault_path, "occ.00000", key_path],
        PASSWORD,
    ));
    deny(observe(
        "tracked",
        OBSERVED,
        "kdbx4",
        &["occ.00000", vault_path, "occ.00001", vault_path],
        PASSWORD,
    ));
    deny(with_pipe(
        cli()
            .arg("__recorded-keepass-approval")
            .args(scope)
            .args(["tracked", OBSERVED, "kdbx4", "--"])
            .args(selected),
        b"",
    ));
    let mut invalid = report.clone();
    invalid["recorded_source"]["path"] = serde_json::json!("CANARY");
    refused(replay(&["source"], &serde_json::to_vec(&invalid).unwrap()));
    let mut invalid = report.clone();
    invalid["recorded_source"]["key_file_ordinal"] = serde_json::json!(0);
    refused(replay(&["source"], &serde_json::to_vec(&invalid).unwrap()));

    accepted(with_pipe(
        cli().arg("put-keepass").args(scope).arg("inventory"),
        &framed,
    ));
    let original = fs::read(&key).unwrap();
    fs::write(&key, original).unwrap();
    deny(observe("tracked", OBSERVED, "kdbx4", &selected, PASSWORD));
    let stored = cli()
        .arg("get-keepass")
        .args(scope)
        .arg("inventory")
        .output()
        .unwrap();
    assert_eq!(accepted(stored), report);
    accepted(cli().arg("verify").args(scope).output().unwrap());
    check_recorded_workloads(scope, OBSERVED);
}

fn check_recorded_workloads(scope: [&str; 3], observed: &str) {
    use ds_domain::keepass::workloads::{transfer::Source, Review};
    use serde_json::json;

    let query = |request: Value, flags: &[&str]| {
        with_pipe(
            cli()
                .arg("review-keepass-workloads")
                .args(scope)
                .arg("inventory")
                .args(flags),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let current = json!({"schema_version":1});
    let initial = accepted(query(current.clone(), &["--snapshot"]));
    let at = ds_domain::graph::timestamp(observed)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let start = at - 2 * 86_400_000_000_000_i64;
    let records = json!([
        {"workload":7,"occurrence":0,"observed_ns":at,"valid_from_ns":start},
        {"workload":11,"occurrence":0,"observed_ns":at,"valid_from_ns":start,"valid_to_ns":at},
        {"workload":7,"occurrence":1,"observed_ns":at,"valid_from_ns":at},
        {"workload":13,"occurrence":1,"observed_ns":at,"valid_from_ns":at+1},
        {"workload":17,"occurrence":1,"observed_ns":at+1,"valid_from_ns":start},
        {"workload":19,"occurrence":2,"observed_ns":at,"valid_from_ns":at}
    ]);
    let lineage = accepted(with_pipe(
        cli().arg("lineage-snapshot").args(scope).arg("tracked"),
        &serde_json::to_vec(&records).unwrap(),
    ));
    accepted(with_pipe(
        cli().arg("put-lineage").args(scope).arg("tracked"),
        &serde_json::to_vec(&lineage).unwrap(),
    ));
    let transfer = accepted(
        cli()
            .arg("export-keepass-source")
            .args(scope)
            .args(["inventory", "71"])
            .output()
            .unwrap(),
    );
    let source = Source::decode(&serde_json::to_vec(&transfer).unwrap()).unwrap();
    assert_eq!(source.scan_run(), 71);
    assert_eq!(transfer["scan"], lineage["scan"]);
    let report = accepted(query(current.clone(), &[]));
    let files = &report["result"]["files"];
    assert_eq!(report["result"]["reference_coverage"]["declared"], 6);
    assert_eq!(files[0]["role"], "vault");
    assert_eq!(files[0]["declarations"]["active"][0]["workload"], 7);
    assert_eq!(files[0]["declarations"]["ended"], 1);
    assert_eq!(files[1]["role"], "key_file");
    assert_eq!(files[1]["declarations"]["active"][0]["workload"], 7);
    assert_eq!(files[1]["declarations"]["not_yet_effective"], 1);
    assert_eq!(files[1]["declared_after_known_at"], 1);
    assert!(!files.to_string().contains("\"workload\":19"));
    let portable = accepted(query(current, &["--snapshot"]));
    let bytes = serde_json::to_vec(&portable).unwrap();
    let review = Review::decode(&bytes).unwrap();
    let graph = review.graph().unwrap();
    let references: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .filter(|relation| relation.from_id == "workload.7")
        .map(|relation| relation.to_id.as_str())
        .collect();
    assert_eq!(references, ["file.vault", "file.key"]);
    let replay = |flags: &[&str], bytes: &[u8]| {
        with_pipe(cli().arg("from-keepass-workload-review").args(flags), bytes)
    };
    assert_eq!(accepted(replay(&[], &bytes)), report);
    assert!(accepted(replay(&["lineage", "workload.7"], &bytes))
        .to_string()
        .contains("file.key"));
    assert_eq!(
        accepted(query(
            json!({"schema_version":1,"references_through":0}),
            &["--snapshot"]
        )),
        initial
    );
    let prior = accepted(query(
        json!({"schema_version":1,"effective_at":"2099-06-02T00:00:00Z"}),
        &["--snapshot"],
    ));
    let prior = Review::decode(&serde_json::to_vec(&prior).unwrap()).unwrap();
    assert!(!prior.report().unwrap().inventory_effective);
    assert!(prior
        .graph()
        .unwrap()
        .graph()
        .relationships
        .iter()
        .all(|edge| { edge.relation == ds_domain::graph::Relation::References }));
    let deny = |out: Output| assert!(!out.status.success() && out.stdout.is_empty());
    deny(query(
        json!({"schema_version":1,"known_at":"2099-06-02T00:00:00Z"}),
        &[],
    ));
    deny(query(
        json!({"schema_version":1,"references_through":2}),
        &[],
    ));
    let mut invalid = portable;
    invalid["references"]["items"][0]["occurrence"] = json!(2);
    deny(replay(&[], &serde_json::to_vec(&invalid).unwrap()));
}

#[test]
fn sealed_keepass_inventory_projects_groups_and_revisions_without_values() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    let update = |path: &Path, password: &[u8], query: &[&str]| {
        let output = with_pipe(
            cli()
                .args(["synthetic-kdbx-inventory-file", AT])
                .arg(path)
                .args(query),
            password,
        );
        for bytes in [&output.stdout, &output.stderr] {
            let text = std::str::from_utf8(bytes).unwrap();
            for canary in [
                "CANARY",
                "SYNTHETIC vault envelope only",
                "AAAAAAAAAAAAAAAAAAAA",
            ] {
                assert!(!text.contains(canary));
            }
        }
        output
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let basic = fixtures.join("kdbx-authenticated-v1.kdbx");
    // The local path policy refuses parent traversal. The checked-in fixtures
    // are selected by their canonical checkout paths.
    let basic = basic.canonicalize().unwrap();
    let historical = fixtures
        .join("kdbx-inventory-v1.kdbx")
        .canonicalize()
        .unwrap();
    let basic_report = accepted(update(&basic, PASSWORD, &["inventory"]));
    assert_eq!(basic_report["result"]["groups"], json!([{"parent":null}]));
    assert_eq!(
        basic_report["result"]["entries"],
        json!([{
            "group":0,"current":{"modified_unix_seconds":null,"password_field":"present"},"history":[]
        }])
    );

    let report = accepted(update(&historical, PASSWORD, &["inventory"]));
    assert_eq!(
        report["result"]["envelope"]["header"]["compression"],
        "gzip"
    );
    assert_eq!(report["result"]["envelope"]["header"]["cipher"], "chacha20");
    assert_eq!(
        report["result"]["groups"],
        json!([{"parent":null},{"parent":0}])
    );
    assert_eq!(report["result"]["attachments"], 1);
    assert_eq!(
        report["result"]["entries"],
        json!([{
            "group":1,
            "current":{"modified_unix_seconds":1772323200,"password_field":"protected"},
            "history":[
                {"modified_unix_seconds":1767225600,"password_field":"absent"},
                {"modified_unix_seconds":1769904000,"password_field":"present"}
            ]
        }])
    );
    let catalog = accepted(update(&historical, PASSWORD, &["catalog"]));
    let result = &catalog["result"];
    assert_eq!(result["runs"][0]["coverage"], "partial");
    let observations = result["observations"].as_array().unwrap();
    assert_eq!(observations.len(), 4);
    assert!(observations
        .iter()
        .any(|o| o["rule_id"] == "kdbx.protected-password-field.v1"));
    let lineage = accepted(update(&historical, PASSWORD, &["lineage", "entry.00"]));
    let links = lineage["result"]["links"].as_array().unwrap();
    assert!(links
        .iter()
        .any(|link| link["relationship_id"] == "stored.00.03"));
    assert!(links.iter().all(|link| link["relation"] != "ROTATED_TO"));

    refused(update(&historical, b"SYNTHETIC invalid", &["inventory"]));
    refused(update(&historical, PASSWORD, &["inventory", "extra"]));
    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-inventory-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let tampered = dir.0.join("CANARY-tampered");
    let mut invalid = fs::read(&historical).unwrap();
    let payload = invalid
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4
        + 64
        + 36;
    invalid[payload] ^= 1;
    fs::write(&tampered, invalid).unwrap();
    refused(update(&tampered, PASSWORD, &["inventory"]));

    let snapshot = update(&historical, PASSWORD, &["snapshot"]);
    let projected = accepted(snapshot.clone());
    let fixture = include_bytes!("../../../fixtures/keepass-snapshot-v1.json");
    assert_eq!(projected, serde_json::from_slice::<Value>(fixture).unwrap());
    let imported = accepted(with_pipe(
        cli().args(["from-keepass-snapshot", "inventory"]),
        &snapshot.stdout,
    ));
    assert_eq!(imported["result"], projected["inventory"]);

    const DOMAIN: &str = "domain.synthetic";
    let keys_path = dir.0.join("keys");
    let database = dir.0.join("database");
    let copy = dir.0.join("copy");
    for path in [&keys_path, &database, &copy] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let keys = keys_path.to_str().unwrap();
    let db = database.to_str().unwrap();
    let copy = copy.to_str().unwrap();
    let init = cli().args(["init-key", keys]).output().unwrap();
    assert!(init.status.success() && init.stderr.is_empty());
    let put = ["put-keepass", db, keys, DOMAIN, "vault"];
    refused(with_pipe(cli().args(put), &fs::read(&historical).unwrap()));
    assert!(fs::read_dir(db).unwrap().next().is_none());
    for bytes in [snapshot.stdout.as_slice(), fixture] {
        assert_eq!(
            accepted(with_pipe(cli().args(put), bytes)),
            json!({"stored":true})
        );
    }
    let other = update(&basic, PASSWORD, &["snapshot"]);
    assert!(other.status.success());
    refused(with_pipe(cli().args(put), &other.stdout));
    accepted(
        cli()
            .args(["copy", db, keys, DOMAIN, copy, keys])
            .output()
            .unwrap(),
    );
    for directory in [db, copy] {
        let page = accepted(
            cli()
                .args(["list-keepass", directory, keys, DOMAIN])
                .output()
                .unwrap(),
        );
        assert_eq!(page["runs"][0]["historical_revisions"], 2);
        assert_eq!(page["next_after"], Value::Null);
        let saved = cli()
            .args(["get-keepass", directory, keys, DOMAIN, "vault"])
            .output()
            .unwrap();
        assert!(saved.status.success() && saved.stderr.is_empty());
        assert_eq!(saved.stdout, snapshot.stdout);
        assert_eq!(
            accepted(with_pipe(
                cli().args(["from-keepass-snapshot", "lineage", "entry.00"]),
                &saved.stdout
            )),
            lineage,
        );
    }
}

#[test]
fn opens_argon2id_and_legacy_argon2d_synthetic_vaults() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .canonicalize()
        .unwrap();
    let id = fixtures.join("kdbx-argon2id-v1.kdbx");
    let d = fixtures.join("kdbx-argon2d-v1.kdbx");
    let run = |operation, path: &Path, password: &[u8], query| {
        with_pipe(cli().args([operation, AT]).arg(path).arg(query), password)
    };
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    let id_report = accepted(run("synthetic-kdbx-auth-file", &id, PASSWORD, "report"));
    let d_report = accepted(run("synthetic-kdbx-auth-file", &d, PASSWORD, "report"));
    assert_eq!(
        id_report["result"]["header"]["kdf"],
        json!({"algorithm":"argon2id","memory_bytes":67108864,"iterations":3,"parallelism":2,"version":19}),
    );
    assert_eq!(
        d_report["result"]["header"]["kdf"],
        json!({"algorithm":"argon2d","memory_bytes":66561,"iterations":2,"parallelism":2,"version":16}),
    );
    for (path, report, flag, histories) in [
        (&id, id_report, "protected", 1),
        (&d, d_report, "present", 0),
    ] {
        assert_eq!(report["result"]["header"]["header_hmac_checked"], true);
        let inventory = accepted(run(
            "synthetic-kdbx-inventory-file",
            path,
            PASSWORD,
            "inventory",
        ));
        let inventory = &inventory["result"];
        assert_eq!(inventory["envelope"], report["result"]);
        assert_eq!(inventory["groups"], json!([{"parent":null}]));
        assert_eq!(inventory["entries"].as_array().unwrap().len(), 1);
        let entry = &inventory["entries"][0];
        assert_eq!(entry["current"]["password_field"], flag);
        assert_eq!(entry["history"].as_array().unwrap().len(), histories);
    }
    let snapshot = accepted(run(
        "synthetic-kdbx-inventory-file",
        &id,
        PASSWORD,
        "snapshot",
    ));
    assert!(snapshot.get("envelope").is_none());
    assert_eq!(
        snapshot["inventory"]["entries"][0]["history"][0]["password_field"],
        "protected"
    );
    refused(run(
        "synthetic-kdbx-auth-file",
        &id,
        b"SYNTHETIC wrong password",
        "report",
    ));

    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-argon2-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let path = dir.0.join("tampered.kdbx");
    let mut invalid = fs::read(&d).unwrap();
    let header_end = invalid
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    let first_ciphertext_byte = header_end + 64 + 36;
    invalid[first_ciphertext_byte] ^= 1;
    fs::write(&path, invalid).unwrap();
    refused(run(
        "synthetic-kdbx-inventory-file",
        &path,
        PASSWORD,
        "inventory",
    ));
}

#[test]
fn opens_synthetic_vaults_with_a_pinned_key_file() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .canonicalize()
        .unwrap();
    let combined = fixtures.join("kdbx-password-and-key-v1.kdbx");
    let key_only = fixtures.join("kdbx-key-only-v1.kdbx");
    let key = fixtures.join("kdbx-synthetic-v2.keyx");
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    let run = |operation, database: &Path, key: Option<&Path>, secret: &[u8], query| {
        let mut command = cli();
        command.args([operation, AT]).arg(database);
        if let Some(key) = key {
            command.arg("--key-file").arg(key);
        }
        with_pipe(command.arg(query), secret)
    };
    for (database, password) in [
        (combined.as_path(), PASSWORD),
        (key_only.as_path(), b"".as_slice()),
    ] {
        let report = accepted(run(
            "synthetic-kdbx-auth-file",
            database,
            Some(&key),
            password,
            "report",
        ));
        assert_eq!(report["result"]["header"]["header_hmac_checked"], true);
        let inventory = accepted(run(
            "synthetic-kdbx-inventory-file",
            database,
            Some(&key),
            password,
            "inventory",
        ));
        let metadata = &inventory["result"];
        assert_eq!(metadata["envelope"], report["result"]);
        assert_eq!(metadata["groups"], json!([{"parent":null}]));
        assert_eq!(
            metadata["entries"][0]["current"]["password_field"],
            "protected"
        );
        assert_eq!(
            metadata["entries"][0]["history"].as_array().unwrap().len(),
            1
        );
        let snapshot = accepted(run(
            "synthetic-kdbx-inventory-file",
            database,
            Some(&key),
            password,
            "snapshot",
        ));
        assert_eq!(snapshot["inventory"]["entries"], metadata["entries"]);
        assert!(snapshot.get("envelope").is_none());
    }
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        None,
        PASSWORD,
        "report",
    ));
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        Some(&key),
        b"",
        "report",
    ));
    refused(run(
        "synthetic-kdbx-auth-file",
        &key_only,
        Some(&key),
        PASSWORD,
        "report",
    ));
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        Some(&combined),
        PASSWORD,
        "report",
    ));

    let root = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-keyfile-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let bad_key = root.0.join("SYNTHETIC-CANARY.keyx");
    fs::write(&bad_key, [0x21; 32]).unwrap();
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        Some(&bad_key),
        PASSWORD,
        "report",
    ));
    let link = root.0.join("linked-key");
    symlink(&key, &link).unwrap();
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        Some(&link),
        PASSWORD,
        "report",
    ));
    fs::OpenOptions::new()
        .write(true)
        .open(&bad_key)
        .unwrap()
        .set_len(64 * 1024 + 1)
        .unwrap();
    refused(run(
        "synthetic-kdbx-auth-file",
        &combined,
        Some(&bad_key),
        PASSWORD,
        "report",
    ));
    let stdin_file = File::open(&key).unwrap();
    refused(
        cli()
            .args(["synthetic-kdbx-auth-file", AT])
            .arg(&combined)
            .arg("--key-file")
            .arg(&key)
            .arg("report")
            .stdin(stdin_file)
            .output()
            .unwrap(),
    );
}

#[test]
fn legacy_keepass_inventory_preserves_its_evidence_and_checks_integrity() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    const LEGACY: &str = "synthetic-kdbx3-inventory-file";
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .canonicalize()
        .unwrap();
    let legacy = fixtures.join("kdbx-legacy-inventory-v1.kdbx");
    let run = |op, path: &Path, password: &[u8], query| {
        with_pipe(cli().args([op, AT]).arg(path).arg(query), password)
    };
    let report = accepted(run(LEGACY, &legacy, PASSWORD, "inventory"));
    let result = &report["result"];
    assert_eq!(result["envelope"]["header"]["major_version"], 3);
    assert_eq!(result["envelope"]["header"]["minor_version"], 1);
    assert_eq!(
        result["envelope"]["header"]["header_checksum_matches"],
        true
    );
    assert_eq!(result["envelope"]["header"]["header_hmac_checked"], false);
    assert_eq!(result["envelope"]["stream_start_matches"], true);
    assert_eq!(result["envelope"]["plaintext_blocks_checked"], 1);
    assert!(result["envelope"].get("ciphertext_blocks").is_none());
    assert_eq!(result["groups"], json!([{"parent":null}]));
    assert_eq!(result["attachments"], 1);
    let entry = &result["entries"][0];
    assert!(entry["current"]["modified_unix_seconds"].is_i64());
    assert_eq!(entry["history"].as_array().unwrap().len(), 2);
    assert_eq!(entry["current"]["password_field"], "protected");
    let snapshot = run(LEGACY, &legacy, PASSWORD, "snapshot");
    let decoded = accepted(snapshot.clone());
    assert_eq!(decoded["schema_version"], 2);
    assert_eq!(decoded["integrity"], "kdbx3_plaintext_hashes");
    assert_eq!(decoded["inventory"]["entries"], result["entries"]);
    let direct = accepted(run(LEGACY, &legacy, PASSWORD, "catalog"));
    assert_eq!(direct["result"]["runs"][0]["coverage"], "partial");
    let overview = accepted(run(LEGACY, &legacy, PASSWORD, "overview"));
    assert_eq!(
        overview["result"]["relationships"],
        json!({
            "confirmed":0, "declared":3, "inferred":0, "unknown":0
        })
    );
    assert_eq!(
        accepted(with_pipe(
            cli().args(["from-keepass-snapshot", "overview"]),
            &snapshot.stdout,
        )),
        overview,
    );
    assert_eq!(
        accepted(with_pipe(
            cli().args(["from-keepass-snapshot", "catalog"]),
            &snapshot.stdout
        )),
        direct,
    );

    refused(run("synthetic-kdbx-auth-file", &legacy, PASSWORD, "report"));
    refused(run(
        "synthetic-kdbx-inventory-file",
        &legacy,
        PASSWORD,
        "inventory",
    ));
    refused(run(
        LEGACY,
        &fixtures.join("kdbx-inventory-v1.kdbx"),
        PASSWORD,
        "inventory",
    ));
    refused(run(LEGACY, &legacy, b"SYNTHETIC invalid", "inventory"));

    let root = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx3-inventory-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let invalid = root.0.join("tampered.kdbx");
    let bytes = fs::read(&legacy).unwrap();
    let field = bytes
        .windows(7)
        .position(|window| window == [10, 4, 0, 2, 0, 0, 0])
        .unwrap();
    let mut changed_header = bytes.clone();
    changed_header[field + 3] = 3;
    fs::write(&invalid, changed_header).unwrap();
    refused(run(LEGACY, &invalid, PASSWORD, "inventory"));
    let mut corrupt = bytes.clone();
    let tail = corrupt.len() - 2;
    corrupt[tail] ^= 1;
    for candidate in [corrupt, bytes[..bytes.len() - 1].to_vec()] {
        fs::write(&invalid, candidate).unwrap();
        refused(run(LEGACY, &invalid, PASSWORD, "inventory"));
    }

    let keys_path = root.0.join("keys");
    let db_path = root.0.join("database");
    for path in [&keys_path, &db_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let keys = keys_path.to_str().unwrap();
    let db = db_path.to_str().unwrap();
    const DOMAIN: &str = "domain.synthetic";
    assert!(cli().args(["init-key", keys]).status().unwrap().success());
    assert_eq!(
        accepted(with_pipe(
            cli().args(["put-keepass", db, keys, DOMAIN, "legacy"]),
            &snapshot.stdout,
        )),
        json!({"stored":true}),
    );
    let saved = cli()
        .args(["get-keepass", db, keys, DOMAIN, "legacy"])
        .output()
        .unwrap();
    assert!(saved.status.success() && saved.stderr.is_empty());
    assert_eq!(saved.stdout, snapshot.stdout);
}

#[test]
fn compares_two_pinned_vaults_by_entry_identity_without_exposing_uuids() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    const LATER_AT: &str = "2026-03-02T00:00:00Z";
    const COMPARED_AT: &str = "2026-03-03T00:00:00Z";
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .canonicalize()
        .unwrap();
    let earlier = fixtures.join("kdbx-comparison-earlier-v1.kdbx");
    let later = fixtures.join("kdbx-comparison-later-v1.kdbx");
    let compare = |later: &Path, password: &[u8], query: &[&str]| {
        with_pipe(
            cli()
                .args(["synthetic-kdbx-between", AT])
                .arg(&earlier)
                .arg(LATER_AT)
                .arg(later)
                .arg(COMPARED_AT)
                .args(query),
            password,
        )
    };
    let report = accepted(compare(&later, PASSWORD, &["comparison"]));
    assert_eq!(
        report["result"],
        json!({
            "earlier_observed_at":AT,
            "later_observed_at":LATER_AT,
            "compared_at":COMPARED_AT,
            "both":[{"earlier":0,"later":1}],
            "earlier_only":[1],
            "later_only":[0]
        }),
    );
    let snapshot = compare(&later, PASSWORD, &["snapshot"]);
    assert!(!String::from_utf8_lossy(&snapshot.stdout).contains("AAAAAAAAAAAAAAAAAAAA"));
    let saved = accepted(snapshot.clone());
    assert_eq!(
        saved,
        serde_json::from_slice::<Value>(include_bytes!(
            "../../../fixtures/keepass-comparison-v1.json"
        ))
        .unwrap(),
    );
    let reopen = |query: &[&str]| {
        accepted(with_pipe(
            cli().arg("from-keepass-comparison").args(query),
            &snapshot.stdout,
        ))
    };
    assert_eq!(reopen(&["comparison"]), report);
    let before = reopen(&["lineage", "later.entry.01", "--as-of", LATER_AT]);
    let after = reopen(&["lineage", "later.entry.01", "--as-of", COMPARED_AT]);
    let comparison_link = |result: &Value| {
        result["result"]["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["relationship_id"] == "keepass-match.01")
    };
    assert!(!comparison_link(&before));
    assert!(comparison_link(&after));
    assert!(!comparison_link(&reopen(&["impact", "earlier.entry.00"])));
    assert_eq!(
        accepted(compare(
            &later,
            PASSWORD,
            &["lineage", "later.entry.01", "--as-of", COMPARED_AT]
        )),
        after
    );

    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-comparison-{}", std::process::id())),
    );
    let keys_path = dir.0.join("keys");
    let catalog_path = dir.0.join("catalog");
    let copy_path = dir.0.join("copy");
    for path in [&dir.0, &keys_path, &catalog_path, &copy_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let keys = keys_path.to_str().unwrap();
    let catalog = catalog_path.to_str().unwrap();
    let copy = copy_path.to_str().unwrap();
    let domain = "domain.synthetic";
    let init = cli().args(["init-key", keys]).output().unwrap();
    assert!(init.status.success() && init.stderr.is_empty());
    let put = ["put-keepass-comparison", catalog, keys, domain, "vault"];
    refused(with_pipe(cli().args(put), &fs::read(&earlier).unwrap()));
    assert!(fs::read_dir(catalog).unwrap().next().is_none());
    for bytes in [
        snapshot.stdout.as_slice(),
        include_bytes!("../../../fixtures/keepass-comparison-v1.json"),
    ] {
        assert_eq!(
            accepted(with_pipe(cli().args(put), bytes)),
            json!({"stored":true})
        );
    }
    let mut conflicting = saved.clone();
    conflicting["matches"] = json!([]);
    refused(with_pipe(
        cli().args(put),
        &serde_json::to_vec(&conflicting).unwrap(),
    ));
    accepted(
        cli()
            .args(["copy", catalog, keys, domain, copy, keys])
            .output()
            .unwrap(),
    );
    for directory in [catalog, copy] {
        let page = accepted(
            cli()
                .args(["list-keepass-comparisons", directory, keys, domain])
                .output()
                .unwrap(),
        );
        assert_eq!(
            page,
            json!({"schema_version":1,"runs":[{
            "run":"vault","earlier_observed_at":AT,"later_observed_at":LATER_AT,
            "compared_at":COMPARED_AT,"earlier_entries":2,"later_entries":2,"matched_entries":1
        }],"next_after":null})
        );
        let reopened = cli()
            .args(["get-keepass-comparison", directory, keys, domain, "vault"])
            .output()
            .unwrap();
        assert_eq!(reopened.stdout, snapshot.stdout);
        assert_eq!(accepted(reopened.clone()), saved);
        assert_eq!(
            accepted(with_pipe(
                cli().args([
                    "from-keepass-comparison",
                    "lineage",
                    "later.entry.01",
                    "--as-of",
                    COMPARED_AT
                ]),
                &reopened.stdout,
            )),
            after
        );
    }

    refused(compare(&earlier, PASSWORD, &["comparison"]));
    refused(compare(
        &later,
        b"SYNTHETIC wrong password",
        &["comparison"],
    ));
    refused(compare(
        &fixtures.join("kdbx-legacy-inventory-v1.kdbx"),
        PASSWORD,
        &["comparison"],
    ));
    refused(compare(&later, PASSWORD, &["snapshot", "extra"]));
    let invalid_time = with_pipe(
        cli()
            .args(["synthetic-kdbx-between", LATER_AT])
            .arg(&earlier)
            .arg(AT)
            .arg(&later)
            .args([COMPARED_AT, "comparison"]),
        PASSWORD,
    );
    refused(invalid_time);
}

#[test]
fn recorded_vault_comparison_preserves_both_capture_positions() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    const REKEYED: &[u8] = b"SYNTHETIC after envelope rekey";
    const KEY: &[u8] = b"SYNTHETIC-COMPARISON-KEY-00000001";
    let fixture = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-recorded-pair-{}", std::process::id())),
    );
    let db = fixture.0.join("catalog");
    let keys = fixture.0.join("keys");
    let files = fixture.0.join("source");
    for path in [&fixture.0, &db, &keys, &files] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let specimens = [
        "kdbx-comparison-earlier-v1.kdbx",
        "kdbx-comparison-later-v1.kdbx",
        "kdbx-comparison-earlier-rekeyed-v1.kdbx",
        "kdbx-comparison-later-rekeyed-v1.kdbx",
        "kdbx-synthetic-v2.keyx",
        "kdbx-password-and-key-v1.kdbx",
        "kdbx-key-only-v1.kdbx",
    ];
    let paths = specimens.each_ref().map(|name| files.join(name));
    for (name, path) in specimens.iter().zip(&paths) {
        fs::copy(fixtures.join(name), path).unwrap();
    }
    let raw_key = files.join("z-CANARY");
    fs::write(&raw_key, KEY).unwrap();
    let [a, b, ar, br, key, both, key_only] = paths.each_ref().map(|path| path.to_str().unwrap());
    let raw_key = raw_key.to_str().unwrap();
    let scope = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    assert!(cli()
        .arg("init-key")
        .arg(&keys)
        .output()
        .unwrap()
        .status
        .success());
    for run in ["first", "second"] {
        accepted(
            cli()
                .args(["scan", "--summary", "--record-move-evidence", "--save"])
                .args(scope)
                .args([run, "--"])
                .arg(&files)
                .output()
                .unwrap(),
        );
    }
    let first = ["first", "2099-06-03T00:00:00Z"];
    let second = ["second", "2099-06-04T00:00:00Z"];
    let compare = |operation,
                   runs: [[&str; 2]; 2],
                   earlier: &[&str],
                   later: &[&str],
                   separate,
                   password: &[u8]| {
        let mut command = cli();
        command
            .arg(operation)
            .args(scope)
            .args(runs[0])
            .args(runs[1])
            .arg("2099-06-05T00:00:00Z");
        if separate {
            command.arg("--separate-passwords");
        }
        with_pipe(
            command.arg("--").args(earlier).arg("--").args(later),
            password,
        )
    };
    let frame = |earlier: &[u8], later: &[u8]| {
        let mut output = Vec::new();
        for password in [earlier, later] {
            output.extend_from_slice(&u16::try_from(password.len()).unwrap().to_le_bytes());
            output.extend_from_slice(password);
        }
        output
    };
    let operation = "compare-occurrence-keepass";
    let runs = [first, second];
    let earlier = ["occ.00000", ar, "occ.00006", key];
    let later = ["occ.00002", br, "occ.00007", raw_key];
    let password = frame(b"", REKEYED);
    let saved = compare(operation, runs, &earlier, &later, true, &password);
    for marker in [PASSWORD, REKEYED, KEY, files.as_os_str().as_encoded_bytes()] {
        assert!(!saved
            .stdout
            .windows(marker.len())
            .any(|part| part == marker));
    }
    let result = accepted(saved.clone());
    assert_eq!(result["schema_version"], 2);
    assert_eq!(result["matches"], json!([{"earlier":0,"later":1}]));
    for (side, query) in [("earlier", "earlier-snapshot"), ("later", "later-snapshot")] {
        let output = with_pipe(
            cli().args(["from-keepass-comparison", query]),
            &saved.stdout,
        );
        assert_eq!(accepted(output), result[side]);
    }
    let sources = with_pipe(
        cli().args(["from-keepass-comparison", "source"]),
        &saved.stdout,
    );
    let sources = accepted(sources);
    assert_eq!(
        sources["result"]["earlier"],
        result["earlier"]["recorded_source"]
    );
    assert_eq!(
        sources["result"]["later"],
        result["later"]["recorded_source"]
    );
    assert_eq!(sources["result"]["earlier"]["capture"]["sequence"], 1);
    assert_eq!(sources["result"]["later"]["capture"]["sequence"], 2);
    assert_eq!(sources["result"]["earlier"]["key_file_ordinal"], 6);
    assert_eq!(sources["result"]["later"]["key_file_ordinal"], 7);
    for (field, value) in [
        ("sequence", json!(1)),
        (
            "completed_at",
            result["earlier"]["recorded_source"]["capture"]["completed_at"].clone(),
        ),
    ] {
        let mut invalid = result.clone();
        invalid["later"]["recorded_source"]["capture"][field] = value;
        refused(with_pipe(
            cli().args(["from-keepass-comparison", "source"]),
            &serde_json::to_vec(&invalid).unwrap(),
        ));
    }
    let mut invalid = result.clone();
    invalid["later"]["schema_version"] = json!(1);
    invalid["later"]
        .as_object_mut()
        .unwrap()
        .remove("recorded_source");
    refused(with_pipe(
        cli().args(["from-keepass-comparison", "comparison"]),
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let catalog = accepted(with_pipe(
        cli().args(["from-keepass-comparison", "catalog"]),
        &saved.stdout,
    ))
    .to_string();
    for id in [
        "earlier.file.vault",
        "later.file.vault",
        "earlier.file.key",
        "later.file.key",
    ] {
        assert!(catalog.contains(id), "{id} missing from the graph");
    }
    let unkeyed_earlier = ["occ.00001", a];
    let unkeyed_later = ["occ.00003", b];
    let asymmetric = accepted(compare(
        operation,
        runs,
        &earlier,
        &unkeyed_later,
        true,
        &frame(b"", PASSWORD),
    ));
    for (left, right, separate, unlock) in [
        (
            unkeyed_earlier.as_slice(),
            unkeyed_later.as_slice(),
            false,
            PASSWORD.to_vec(),
        ),
        (
            unkeyed_earlier.as_slice(),
            later.as_slice(),
            true,
            frame(PASSWORD, REKEYED),
        ),
    ] {
        let pair = accepted(compare(operation, runs, left, right, separate, &unlock));
        assert_eq!(pair["matches"], result["matches"]);
    }
    let shared = accepted(compare(
        operation,
        runs,
        &["occ.00005", both, "occ.00006", key],
        &["occ.00004", key_only, "occ.00006", key],
        true,
        &frame(PASSWORD, b""),
    ));
    for side in ["earlier", "later"] {
        assert_eq!(shared[side]["recorded_source"]["key_file_ordinal"], 6);
    }
    let deny = |out: Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    deny(compare(
        operation,
        runs,
        &earlier,
        &later,
        true,
        &frame(REKEYED, b""),
    ));
    deny(compare(
        operation,
        [["second", first[1]], ["first", second[1]]],
        &earlier,
        &later,
        true,
        &password,
    ));
    deny(compare(
        operation,
        runs,
        &["occ.00001", ar, "occ.00006", key],
        &later,
        true,
        &password,
    ));
    deny(compare(
        "__recorded-keepass-pair-approval",
        runs,
        &earlier,
        &later,
        true,
        b"",
    ));
    let read = |command| with_pipe(cli().arg(command).args(scope).arg("pair"), &saved.stdout);
    accepted(read("put-keepass-comparison"));
    fs::write(raw_key, KEY).unwrap();
    deny(compare(operation, runs, &earlier, &later, true, &password));
    assert_eq!(accepted(read("get-keepass-comparison")), result);
    check_paired_workloads(scope, &result, asymmetric);
}

fn check_paired_workloads(scope: [&str; 3], pair: &Value, asymmetric: Value) {
    let encode = |value: &Value| serde_json::to_vec(value).unwrap();
    let timestamp = |side: &str| {
        ds_domain::graph::timestamp(pair[side]["observed_at"].as_str().unwrap())
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let first = timestamp("earlier");
    let second = timestamp("later");
    let declaration = |workload, occurrence, at: i64| {
        json!({
            "workload":workload, "occurrence":occurrence, "observed_ns":at, "valid_from_ns":at
        })
    };
    for (run, items) in [
        (
            "first",
            json!([
                declaration(7, 0, first),
                declaration(7, 6, first),
                declaration(9, 0, first),
                declaration(11, 0, first),
                declaration(17, 6, first + 1),
                declaration(19, 1, first)
            ]),
        ),
        (
            "second",
            json!([
                declaration(70, 2, second), declaration(70, 3, second), declaration(9, 2, second),
                {"workload":70, "occurrence":7, "observed_ns":second, "valid_from_ns":second-1, "valid_to_ns":second},
                {"workload":110, "occurrence":7, "observed_ns":second, "valid_from_ns":second+1}
            ]),
        ),
    ] {
        let lineage = accepted(with_pipe(
            cli().arg("lineage-snapshot").args(scope).arg(run),
            &encode(&items),
        ));
        accepted(with_pipe(
            cli().arg("put-lineage").args(scope).arg(run),
            &encode(&lineage),
        ));
    }
    let review = |id, inventory: &Value| {
        accepted(with_pipe(
            cli().arg("put-keepass").args(scope).arg(id),
            &encode(inventory),
        ));
        accepted(with_pipe(
            cli()
                .arg("review-keepass-workloads")
                .args(scope)
                .args([id, "--snapshot"]),
            br#"{"schema_version":1}"#,
        ))
    };
    let earlier = review("earlier-vault", &pair["earlier"]);
    let later = review("later-vault", &pair["later"]);
    let later_unkeyed = review("later-unkeyed", &asymmetric["later"]);
    let alignment = json!({"workloads":[{"earlier":11,"later":110},{"earlier":7,"later":70}]});
    let records = |objects: [&Value; 4]| objects.map(encode).join(&b'\n');
    let input = records([pair, &earlier, &later, &alignment]);
    let command = "compare-keepass-workload-reviews";
    let export = with_pipe(cli().args([command, "--snapshot"]), &input);
    let archived = accepted(export.clone());
    let report = accepted(with_pipe(cli().arg(command), &input));
    let result = &report["result"];
    assert_eq!(result["entries"]["both"], pair["matches"]);
    assert_eq!(result["earlier"]["declarations_after_known_at"], 1);
    assert_eq!(result["earlier"]["declarations_outside_selection"], 1);
    assert_eq!(result["later"]["declarations_outside_selection"], 1);
    let workloads = result["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 4);
    assert_eq!(workloads[0]["earlier_workload"], 7);
    assert_eq!(workloads[0]["later_workload"], 70);
    assert_eq!(workloads[0]["files"][0]["change"], "active_in_both");
    assert_eq!(workloads[0]["files"][1]["change"], "active_earlier_only");
    assert_eq!(workloads[0]["files"][1]["later"]["state"], "ended");
    assert_eq!(
        workloads[1]["files"][1]["later"]["state"],
        "not_yet_effective"
    );
    assert_eq!(workloads[2]["earlier_workload"], 9);
    assert!(workloads[2]["later_workload"].is_null());
    assert!(workloads[3]["earlier_workload"].is_null());
    assert_eq!(workloads[3]["later_workload"], 9);
    assert_eq!(workloads[2]["files"][0]["change"], "workload_unpaired");
    let asym = accepted(with_pipe(
        cli().arg(command),
        &records([
            &asymmetric,
            &earlier,
            &later_unkeyed,
            &json!({"workloads":[{"earlier":7,"later":70}]}),
        ]),
    ));
    assert_eq!(
        asym["result"]["workloads"][0]["files"][1]["change"],
        "file_not_selected"
    );
    assert!(asym["result"]["workloads"][0]["files"][1]["later"].is_null());
    let replay = "from-keepass-workload-comparison";
    assert_eq!(
        accepted(with_pipe(cli().arg(replay), &export.stdout)),
        report
    );
    let lineage = accepted(with_pipe(
        cli().args([replay, "lineage", "later.workload.70"]),
        &export.stdout,
    ));
    assert!(lineage.to_string().contains("reference.later.70.00002"));
    assert!(!lineage.to_string().contains("earlier.workload.7"));
    assert!(!lineage.to_string().contains("reference.later.70.00007"));
    for wrong in [
        records([pair, &later, &earlier, &alignment]),
        records([pair, &earlier, &later_unkeyed, &alignment]),
        records([
            pair,
            &earlier,
            &later,
            &json!({"workloads":[{"earlier":17,"later":70}]}),
        ]),
        records([
            pair,
            &earlier,
            &later,
            &json!({"workloads":[{"earlier":7,"later":70},{"earlier":9,"later":70}]}),
        ]),
    ] {
        let out = with_pipe(cli().arg(command), &wrong);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    }
    let mut invalid = archived.clone();
    invalid["later"]["inventory"]["inventory"]["attachments"] = json!(1);
    refused(with_pipe(cli().arg(replay), &encode(&invalid)));
    let put = |bytes: &[u8]| {
        with_pipe(
            cli()
                .arg("put-keepass-workload-comparison")
                .args(scope)
                .arg("impact"),
            bytes,
        )
    };
    accepted(put(&export.stdout));
    accepted(put(&encode(&archived)));
    refused(put(&encode(&invalid)));
    let mut conflict = archived.clone();
    conflict["alignment"]["workloads"] = json!([]);
    refused(put(&encode(&conflict)));
    let page = accepted(
        cli()
            .arg("list-keepass-workload-comparisons")
            .args(scope)
            .output()
            .unwrap(),
    );
    assert_eq!(page["runs"][0]["aligned_workloads"], 2);
    assert_eq!(page["runs"][0]["earlier"]["reference_receipt"], 1);
    assert_eq!(page["runs"][0]["later"]["reference_receipt"], 2);
    let restored = cli()
        .arg("get-keepass-workload-comparison")
        .args(scope)
        .arg("impact")
        .output()
        .unwrap();
    assert_eq!(accepted(restored.clone()), archived);
    assert_eq!(
        accepted(with_pipe(cli().arg(replay), &restored.stdout)),
        report
    );

    let verify = |archive, sources: &Value| {
        with_pipe(
            cli()
                .arg("replay-keepass-workload-comparison")
                .args(scope)
                .arg(archive),
            &encode(sources),
        )
    };
    let sources = json!({
        "schema_version":1,
        "inventory_comparison":"pair",
        "earlier":"earlier-vault",
        "later":"later-vault"
    });
    let verified = verify("impact", &sources);
    assert_eq!(accepted(verified.clone()), archived);
    assert_eq!(
        accepted(with_pipe(cli().arg(replay), &verified.stdout)),
        report
    );

    let mut different_pair = pair.clone();
    different_pair["matches"] = json!([]);
    accepted(with_pipe(
        cli()
            .arg("put-keepass-comparison")
            .args(scope)
            .arg("different"),
        &encode(&different_pair),
    ));
    for (field, invalid) in [
        ("inventory_comparison", "different"),
        ("later", "earlier-vault"),
        ("later", "later-unkeyed"),
        ("earlier", "missing"),
    ] {
        let mut wrong = sources.clone();
        wrong[field] = json!(invalid);
        refused(verify("impact", &wrong));
    }

    let mut altered = archived;
    let declared = &mut altered["earlier"]["references"]["summary"]["declared"];
    *declared = json!(declared.as_u64().unwrap() + 1);
    accepted(with_pipe(
        cli()
            .arg("put-keepass-workload-comparison")
            .args(scope)
            .arg("altered"),
        &encode(&altered),
    ));
    refused(verify("altered", &sources));
}

#[test]
fn compares_rekeyed_captures_with_capture_specific_unlock_components() {
    const SHARED: &[u8] = b"SYNTHETIC vault envelope only";
    const LATER_PASSWORD: &[u8] = b"SYNTHETIC after envelope rekey";
    const LATER_KEY: &[u8] = b"SYNTHETIC-COMPARISON-KEY-00000001";
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .canonicalize()
        .unwrap();
    let original_earlier = fixtures.join("kdbx-comparison-earlier-v1.kdbx");
    let original_later = fixtures.join("kdbx-comparison-later-v1.kdbx");
    let earlier = fixtures.join("kdbx-comparison-earlier-rekeyed-v1.kdbx");
    let later = fixtures.join("kdbx-comparison-later-rekeyed-v1.kdbx");
    let earlier_key = fixtures.join("kdbx-synthetic-v2.keyx");
    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-rekey-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let later_key = dir.0.join("later.key");
    fs::write(&later_key, LATER_KEY).unwrap();
    let earlier_key = earlier_key.to_str().unwrap();
    let later_key = later_key.to_str().unwrap();

    let command = |earlier: &Path, later: &Path, options: &[&str]| {
        let mut command = cli();
        command
            .args(["synthetic-kdbx-between", AT])
            .arg(earlier)
            .arg("2026-03-02T00:00:00Z")
            .arg(later)
            .args(["2026-03-03T00:00:00Z", "--separate-passwords"])
            .args(options)
            .arg("snapshot");
        command
    };
    let frame = |earlier: &[u8], later: &[u8]| {
        let mut bytes = Vec::new();
        for password in [earlier, later] {
            bytes.extend_from_slice(&u16::try_from(password.len()).unwrap().to_le_bytes());
            bytes.extend_from_slice(password);
        }
        bytes
    };
    let expected: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/keepass-comparison-v1.json"
    ))
    .unwrap();
    let first = ["--earlier-key-file", earlier_key];
    let second = ["--later-key-file", later_key];
    let both = [
        "--later-key-file",
        later_key,
        "--earlier-key-file",
        earlier_key,
    ];
    for (a, b, options, passwords) in [
        (
            &original_earlier,
            &original_later,
            &[][..],
            frame(SHARED, SHARED),
        ),
        (
            &earlier,
            &original_later,
            first.as_slice(),
            frame(b"", SHARED),
        ),
        (
            &original_earlier,
            &later,
            second.as_slice(),
            frame(SHARED, LATER_PASSWORD),
        ),
        (
            &earlier,
            &later,
            both.as_slice(),
            frame(b"", LATER_PASSWORD),
        ),
    ] {
        let out = with_pipe(&mut command(a, b, options), &passwords);
        for value in [SHARED, LATER_PASSWORD, LATER_KEY] {
            assert!(!out.stdout.windows(value.len()).any(|bytes| bytes == value));
        }
        assert_eq!(accepted(out), expected);
    }

    let valid = frame(b"", LATER_PASSWORD);
    let mut extra = valid.clone();
    extra.push(0);
    for input in [
        &valid[..valid.len() - 1],
        &extra,
        &frame(LATER_PASSWORD, b""),
        &frame(b"", b"SYNTHETIC wrong password"),
        &frame(b"", &[b'p'; 257]),
        &frame(b"", &[0xff]),
        &frame(b"", b""),
    ] {
        refused(with_pipe(&mut command(&earlier, &later, &both), input));
    }
    for options in [
        &[][..],
        &first,
        &second,
        &[
            "--earlier-key-file",
            later_key,
            "--later-key-file",
            earlier_key,
        ],
        &[
            "--earlier-key-file",
            earlier_key,
            "--later-key-file",
            earlier_key,
        ],
        &[
            "--earlier-key-file",
            earlier_key,
            "--earlier-key-file",
            later_key,
        ],
        &["--key-file", earlier_key, "--later-key-file", later_key],
        &["--separate-passwords"],
    ] {
        refused(with_pipe(&mut command(&earlier, &later, options), &valid));
    }
    let input_file = dir.0.join("synthetic-pipe-bytes");
    fs::write(&input_file, &valid).unwrap();
    refused(
        command(&earlier, &later, &both)
            .stdin(File::open(input_file).unwrap())
            .output()
            .unwrap(),
    );
}

#[test]
fn reads_kdbx4_header_without_key_material() {
    let argon = dictionary(ARGON2ID);
    let mut fixture_header = header(1, CHACHA20, 12, &argon);
    let mut custom_data = b"\0\x01".to_vec();
    item(&mut custom_data, 0x42, b"CANARY-plugin", MARKER);
    custom_data.push(0);
    field(&mut fixture_header, 12, &custom_data);
    let mut fixture = framed(fixture_header);
    let result = accepted(pipe(&["report"], &fixture));
    assert_eq!(
        result,
        json!({"schema_version":1,"synthetic":true,"result":{
            "major_version":4,"minor_version":1,"cipher":"chacha20","compression":"gzip",
            "kdf":{"algorithm":"argon2id","version":19,"iterations":3,"memory_bytes":65536,"parallelism":2},
            "public_custom_data_present":true,"header_checksum_matches":true,"header_hmac_checked":false
        }})
    );
    *fixture.last_mut().unwrap() ^= 1;
    fixture.extend_from_slice(b"SYNTHETIC-CANARY encrypted payload stand-in");
    assert_eq!(accepted(pipe(&["report"], &fixture)), result);

    let catalog = accepted(pipe(&["catalog"], &fixture));
    assert_eq!(catalog["result"]["runs"][0]["coverage"], "partial");
    assert_eq!(
        catalog["result"]["observations"][0]["rule_id"],
        "kdbx.outer-header.v1"
    );
    let lineage = accepted(pipe(&["lineage", "occ.kdbx"], &fixture));
    assert_eq!(lineage["result"]["incomplete_source_coverage"], true);

    let argon_d = framed(header(1, CHACHA20, 12, &dictionary(ARGON2D)));
    assert_eq!(
        accepted(pipe(&["report"], &argon_d))["result"]["kdf"]["algorithm"],
        "argon2d"
    );

    let aes = framed(header(0, AES256_CBC, 16, &dictionary(AES_KDF)));
    let aes = accepted(pipe(&["report"], &aes));
    assert_eq!(aes["result"]["cipher"], "aes256_cbc");
    assert_eq!(aes["result"]["compression"], "none");
    assert_eq!(
        aes["result"]["kdf"],
        json!({"algorithm":"aes_kdf","rounds":1000})
    );
    assert_eq!(aes["result"]["minor_version"], 0);
}

#[test]
fn reads_legacy_header_with_no_checksum_claim() {
    let mut legacy = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\0\x03\0".to_vec();
    for (id, value) in [
        (2, AES256_CBC),
        (3, &[1, 0, 0, 0]),
        (4, MARKER.as_slice()),
        (5, MARKER.as_slice()),
        (6, &6000u64.to_le_bytes()),
        (7, &MARKER[..16]),
        (8, MARKER.as_slice()),
        (9, MARKER.as_slice()),
        (10, &[2, 0, 0, 0]),
        (0, b"\r\n\r\n"),
    ] {
        legacy.push(id);
        legacy.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        legacy.extend_from_slice(value);
    }
    let result = accepted(pipe(&["report"], &legacy));
    assert_eq!(
        result,
        json!({"schema_version":1,"synthetic":true,"result":{
            "major_version":3,"minor_version":1,"cipher":"aes256_cbc","compression":"gzip",
            "kdf":{"algorithm":"aes_kdf","rounds":6000},"public_custom_data_present":false,
            "header_checksum_matches":null,"header_hmac_checked":false
        }})
    );
    refused(pipe(&["report"], &legacy[..legacy.len() - 1]));
    legacy[10] = 4;
    refused(pipe(&["report"], &legacy));
}

#[test]
fn refuses_truncated_corrupt_and_ambiguous_headers() {
    let kdf = dictionary(AES_KDF);
    let outer = header(0, AES256_CBC, 16, &kdf);
    let fixture = framed(outer.clone());
    for end in [
        0,
        8,
        12,
        16,
        20,
        outer.len(),
        fixture.len() - 33,
        fixture.len() - 1,
    ] {
        refused(pipe(&["report"], &fixture[..end]));
    }
    refused(pipe(&["report", "extra"], &fixture));
    let mut wrong_hash = fixture.clone();
    wrong_hash[20] ^= 1;
    refused(pipe(&["report"], &wrong_hash));

    for (id, value) in [(2, CHACHA20), (13, &[][..]), (0, b"\0\0\0\0".as_slice())] {
        let mut invalid = outer.clone();
        field(&mut invalid, id, value);
        refused(pipe(&["report"], &framed(invalid)));
    }
    for (slot, value) in [(8, 2), (10, 3), (13, 0xff)] {
        let mut invalid = outer.clone();
        invalid[slot] = value;
        refused(pipe(&["report"], &framed(invalid)));
    }
    let mut duplicate_salt = kdf[..kdf.len() - 1].to_vec();
    item(&mut duplicate_salt, 0x42, b"S", MARKER);
    duplicate_salt.push(0);
    let mut trailing = kdf.clone();
    trailing.push(0);
    let mut wrong_type = kdf.clone();
    wrong_type[2] = 4;
    for invalid_kdf in [duplicate_salt, trailing, wrong_type, dictionary(&[0; 16])] {
        let invalid = framed(header(0, AES256_CBC, 16, &invalid_kdf));
        refused(pipe(&["report"], &invalid));
    }
    refused(pipe(&["report"], &framed(header(0, AES256_CBC, 12, &kdf))));

    let mut at_limit = fixture;
    at_limit.resize(MAX_PREFIX, 0x73);
    accepted(pipe(&["report"], &at_limit));
    at_limit.push(0x73);
    refused(pipe(&["report"], &at_limit));
}

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn reads_only_a_prefix_of_an_explicit_pinned_file() {
    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let path = dir.0.join("CANARY-synthetic-container");
    let outer = header(0, AES256_CBC, 16, &dictionary(AES_KDF));
    let fixture = framed(outer.clone());
    fs::write(&path, &fixture).unwrap();
    let expected = accepted(pipe(&["report"], &fixture));
    let inspect = |path: &Path| {
        cli()
            .args(["synthetic-kdbx-file", AT])
            .arg(path)
            .arg("report")
            .output()
            .unwrap()
    };
    assert_eq!(accepted(inspect(&path)), expected);

    let f = OpenOptions::new().write(true).open(&path).unwrap();
    f.set_len(65536).unwrap();
    drop(f);
    assert_eq!(accepted(inspect(&path)), expected);

    let link = dir.0.join("symlink");
    symlink(&path, &link).unwrap();
    refused(inspect(&link));
    let hardlink = dir.0.join("hardlink");
    fs::hard_link(&path, &hardlink).unwrap();
    refused(inspect(&path));
    refused(inspect(&hardlink));
    let overlong = dir.0.join("late-header");
    let mut outer = outer;
    field(&mut outer, 12, &vec![b'c'; MAX_PREFIX]);
    fs::write(&overlong, framed(outer)).unwrap();
    refused(inspect(&overlong));
    refused(
        cli()
            .args(["synthetic-kdbx", AT, "report"])
            .stdin(File::open(&path).unwrap())
            .output()
            .unwrap(),
    );
}

#[test]
fn authenticates_a_pinned_kdbx4_header_and_the_entire_ciphertext_stream() {
    const PASSWORD: &[u8] = b"SYNTHETIC vault envelope only";
    const DATABASE: &[u8] = include_bytes!("../../../fixtures/kdbx-authenticated-v1.kdbx");
    let dir = Fixture(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-kdbx-auth-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let path = dir.0.join("CANARY-synthetic-authenticated-vault");
    fs::write(&path, DATABASE).unwrap();
    let authenticate = |file: &Path, password: &[u8], query: &[&str]| {
        let mut child = cli()
            .args(["synthetic-kdbx-auth-file", AT])
            .arg(file)
            .args(query)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(password) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        let out = child.wait_with_output().unwrap();
        for bytes in [&out.stdout, &out.stderr] {
            let text = std::str::from_utf8(bytes).unwrap();
            assert!(!text.contains("CANARY") && !text.contains("SYNTHETIC vault envelope only"));
        }
        out
    };
    let report = accepted(authenticate(&path, PASSWORD, &["report"]));
    assert_eq!(report["result"]["ciphertext_blocks"], 2);
    assert_eq!(report["result"]["header"]["header_hmac_checked"], true);
    assert_eq!(report["result"]["header"]["header_checksum_matches"], true);
    assert_eq!(report["result"]["header"]["kdf"]["rounds"], 13);
    let catalog = accepted(authenticate(&path, PASSWORD, &["catalog"]));
    assert_eq!(
        catalog["result"]["observations"][0]["rule_id"],
        "kdbx.authenticated-envelope.v1"
    );
    assert_eq!(catalog["result"]["runs"][0]["coverage"], "partial");
    let unkeyed = accepted(pipe(&["report"], DATABASE));
    assert_eq!(unkeyed["result"]["header_hmac_checked"], false);

    for password in [
        b"SYNTHETIC wrong password".as_slice(),
        b"",
        &[0xff],
        &[b'x'; 257],
        b"SYNTHETIC vault envelope only\n",
    ] {
        refused(authenticate(&path, password, &["report"]));
    }
    let password_file = dir.0.join("CANARY-password-file");
    fs::write(&password_file, PASSWORD).unwrap();
    refused(
        cli()
            .args(["synthetic-kdbx-auth-file", AT])
            .arg(&path)
            .arg("report")
            .stdin(File::open(password_file).unwrap())
            .output()
            .unwrap(),
    );
    let alias = dir.0.join("alias");
    symlink(&path, &alias).unwrap();
    refused(authenticate(&alias, PASSWORD, &["report"]));

    let header_end = DATABASE
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap()
        + 4;
    let body = header_end + 64;
    let size = u32::from_le_bytes(DATABASE[body + 32..body + 36].try_into().unwrap()) as usize;
    let second = body + 36 + size;
    let terminal = DATABASE.len() - 36;
    let mut modified_header = DATABASE.to_vec();
    let seed = DATABASE[..header_end]
        .windows(32)
        .position(|bytes| bytes == [0x23; 32])
        .unwrap();
    modified_header[seed] ^= 1;
    let digest = Sha256::digest(&modified_header[..header_end]);
    modified_header[header_end..header_end + 32].copy_from_slice(&digest);
    let swapped = [
        &DATABASE[..body],
        &DATABASE[second..terminal],
        &DATABASE[body..second],
        &DATABASE[terminal..],
    ]
    .concat();
    let mut corrupt_length = DATABASE.to_vec();
    corrupt_length[body + 32..body + 36].copy_from_slice(&(-1i32).to_le_bytes());
    let mut over_budget = DATABASE.to_vec();
    let rounds = DATABASE[..header_end]
        .windows(8)
        .position(|bytes| bytes == 13u64.to_le_bytes())
        .unwrap();
    over_budget[rounds..rounds + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    let checksum = Sha256::digest(&over_budget[..header_end]);
    over_budget[header_end..header_end + 32].copy_from_slice(&checksum);
    for invalid in [
        modified_header,
        swapped,
        corrupt_length,
        over_budget,
        DATABASE[..terminal].to_vec(),
        DATABASE[..DATABASE.len() - 1].to_vec(),
        [DATABASE, b"extra"].concat(),
        framed(header(1, AES256_CBC, 16, &dictionary(ARGON2ID))),
    ] {
        fs::write(&path, invalid).unwrap();
        refused(authenticate(&path, PASSWORD, &["report"]));
    }
    for index in [header_end + 32, body + 36, terminal] {
        let mut tampered = DATABASE.to_vec();
        tampered[index] ^= 1;
        fs::write(&path, tampered).unwrap();
        refused(authenticate(&path, PASSWORD, &["report"]));
    }
    OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(4 * 1024 * 1024 + 1)
        .unwrap();
    refused(authenticate(&path, PASSWORD, &["report"]));
}
