use super::{cli, Fixture};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-03-01T00:00:00Z";
const SOURCE: &str = r#"
[alpha-canary]
host=host-canary.invalid
hostaddr=127.0.0.1
port=55433
dbname=db-canary
user=user-canary
passfile=b-canary
sslrootcert=c-canary
sslkey=engine:opaque-canary
sslcert=
[copy-canary]
host=host-canary.invalid
port=55433
dbname=db-canary
user=user-canary
passfile=b-canary
[escaped-canary]
host=host-canary.invalid
port=55433
dbname=db-canary
user=escape:canary
passfile=b-canary
[unmatched-canary]
host=host-canary.invalid
port=55433
dbname=db-canary
user=unmatched-canary
passfile=b-canary
[inline-canary]
host=host-canary.invalid
port=55433
dbname=db-canary
user=user-canary
password=inline-value-canary
passfile=b-canary
sslrootcert=system
[ldap-canary]
host=host-canary.invalid
port=55433
dbname=db-canary
user=user-canary
passfile=b-canary
ldap://directory-canary.invalid/value
"#;
const PASSWORDS: &str = r#"
# a comment outside the row count
host-canary.invalid:5432:db-canary:user-canary:wrong-port-canary
*:55433:db-canary:user-canary:winning-password-canary
host-canary.invalid:55433:db-canary:user-canary:later-password-canary
host-canary.invalid:55433:db-canary:escape\:canary:
"#;

fn replay(args: &[&str], input: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
    output.stdout
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("canary"));
}

#[test]
fn service_report_reaches_first_password_rows_without_exposing_selectors_or_values() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let inputs = fixture.0.join("inputs");
    for dir in [&catalog, &inputs] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let paths = [
        ("a-canary", SOURCE),
        ("b-canary", PASSWORDS),
        ("c-canary", "synthetic trust file"),
    ]
    .map(|(name, contents)| {
        let path = inputs.join(name);
        fs::write(&path, contents).unwrap();
        path.into_os_string().into_string().unwrap()
    });
    let [config, password, ca] = paths.each_ref().map(String::as_str);
    let detected: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        config,
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(
        detected["samples"],
        json!([["postgres_service_config", true]])
    );
    let root = inputs.to_str().unwrap();
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scope,
        &["captured", root],
    ]
    .concat()));
    let observe = [
        &["observe-occurrence-postgres-service-lineage"][..],
        &scope,
        &[
            "captured",
            AT,
            "--base",
            root,
            "--",
            "occ.00000",
            config,
            "occ.00001",
            password,
            "occ.00002",
            ca,
        ],
    ]
    .concat();
    let portable = accepted(cli(&observe));
    let coverage: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "postgres-service-coverage"],
        &portable,
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["recorded_sources"]["ordinals"],
        json!([0, 1, 2])
    );
    assert_eq!(coverage["result"]["matched_references"], 7);
    let services = &coverage["result"]["postgres_service_files"]["services"];
    for index in 0..=1 {
        assert_eq!(
            services[index]["password_selection"],
            json!({"status":"first_match","record":2,"records":4,"kind":"literal"})
        );
    }
    assert_eq!(
        services[2]["password_selection"],
        json!({"status":"first_match","record":4,"records":4,"kind":"empty"})
    );
    assert_eq!(
        services[3]["password_selection"],
        json!({"status":"no_match","records":4})
    );
    assert_eq!(services[4]["inline_password"], "present");
    assert_eq!(
        services[4]["password_selection"],
        json!({"status":"unchecked"})
    );
    assert_eq!(services[4]["settings"][1]["file"]["status"], "deferred");
    assert_eq!(services[5]["has_ldap"], true);
    assert_eq!(
        services[5]["password_selection"],
        json!({"status":"unchecked"})
    );
    assert_eq!(
        services[0]["settings"],
        json!([
            {"role":"password_file","file":{"status":"selected","occurrence":1}},
            {"role":"root_certificate","file":{"status":"selected","occurrence":2}},
            {"role":"client_certificate","file":{"status":"empty"}},
            {"role":"client_key","file":{"status":"deferred"}}
        ])
    );
    let impact: Value = serde_json::from_slice(&accepted(replay(
        &["from-format-lineage", "impact", "pgpass.01.record.02"],
        &portable,
    )))
    .unwrap();
    let reached = impact["result"]["reached"].as_array().unwrap();
    for (index, present) in (1..=6).map(|i| (i, i <= 2)) {
        assert_eq!(
            reached
                .iter()
                .any(|entry| entry["id"] == format!("workload.{index}")),
            present
        );
    }

    let wire: Value = serde_json::from_slice(&portable).unwrap();
    assert_eq!(wire["schema_version"], 34);
    let mut invalid_row = wire.clone();
    invalid_row["postgres_service_files"]["services"][0]["password_selection"]["record"] = json!(5);
    let mut invalid_role = wire.clone();
    invalid_role["postgres_service_files"]["services"][0]["settings"][1]["role"] =
        json!("password_file");
    let mut contradictory = wire.clone();
    contradictory["postgres_service_files"]["services"][0]["inline_password"] = json!("present");
    let mut leaked_value = wire;
    leaked_value["postgres_service_files"]["services"][0]["password_selection"]["value"] =
        json!("private-canary");
    for invalid in [invalid_row, invalid_role, contradictory, leaked_value] {
        refused(replay(
            &["from-format-lineage", "postgres-service-coverage"],
            &serde_json::to_vec(&invalid).unwrap(),
        ));
    }
    let format = accepted(replay(&["from-format-lineage", "snapshot"], &portable));
    accepted(replay(
        &[&["put-format"][..], &scope, &["report"]].concat(),
        &format,
    ));
    accepted(replay(
        &[&["put-format-lineage"][..], &scope, &["report"]].concat(),
        &portable,
    ));
    fs::write(password, format!("{PASSWORDS}\n# changed-canary\n")).unwrap();
    refused(cli(&observe));
    let reopened = accepted(cli(
        &[&["get-format-lineage"][..], &scope, &["report"]].concat()
    ));
    assert_eq!(
        accepted(replay(
            &["from-format-lineage", "postgres-service-coverage"],
            &reopened
        )),
        serde_json::to_vec(&coverage)
            .map(|mut bytes| {
                bytes.push(b'\n');
                bytes
            })
            .unwrap()
    );

    fs::write(
        config,
        format!("{SOURCE}\n[alpha-canary]\ndbname=duplicate-canary\n"),
    )
    .unwrap();
    refused(cli(&[
        "synthetic-postgres-service-lineage",
        AT,
        config,
        "--",
        password,
    ]));
    fs::write(config, SOURCE.replacen("port=55433", "port= 55433", 1)).unwrap();
    let spaced: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-postgres-service-lineage",
        AT,
        "--base",
        root,
        config,
        "--",
        password,
    ])))
    .unwrap();
    assert_eq!(
        spaced["postgres_service_files"]["services"][0]["password_selection"],
        json!({"status":"unchecked"})
    );
    fs::write(config, SOURCE.replacen("port=55433", "port =55433", 1)).unwrap();
    refused(cli(&[
        "synthetic-postgres-service-lineage",
        AT,
        "--base",
        root,
        config,
        "--",
        password,
    ]));
}
