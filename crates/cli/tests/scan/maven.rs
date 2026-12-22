use super::{cli, Fixture};
use ds_domain::{
    formats::{
        lineage::{maven_workloads::Review, transfer::Source, FormatLineage},
        occurrence_review::capture_impact::Snapshot,
    },
    graph::timestamp,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const SETTINGS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<settings xmlns="http://maven.apache.org/SETTINGS/1.2.0"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
          xsi:schemaLocation="http://maven.apache.org/SETTINGS/1.2.0 https://CANARY.invalid/settings.xsd">
  <!-- CANARY -->
  <servers>
    <server>
      <id>CANARY-repository</id>
      <username>CANARY-user</username>
      <password><![CDATA[CANARY-value]]>&amp;&#x31;</password>
      <privateKey>/CANARY/never-open.key</privateKey>
      <passphrase />
      <configuration><password>ignored</password></configuration>
    </server>
    <server><id>CANARY-protected</id><password>memo {CANARY-encrypted}</password></server>
  </servers>
  <proxies>
    <proxy><host>CANARY.invalid</host><password>${env.CANARY_PROXY_PASSWORD}</password></proxy>
  </proxies>
</settings>"#;

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

fn invoke(args: &[&str], bytes: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(args)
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

fn pipe(args: &[&str], bytes: &[u8]) -> Vec<u8> {
    accepted(invoke(args, bytes))
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("CANARY"));
}

fn classify(bytes: &[u8]) -> Value {
    serde_json::from_slice(&pipe(&["synthetic-format"], bytes)).unwrap()
}

#[test]
fn maven_settings_classify_only_supported_xml_credentials() {
    let report = classify(SETTINGS.as_bytes());
    assert_eq!(report["hint"]["format"], "maven_settings");
    assert_eq!(report["rule_version"], ds_domain::formats::RULE_VERSION);
    assert_eq!(report["hint"]["potential_credential_field"], true);
    assert_eq!(
        report["hint"]["credential_value_kinds"],
        json!(["empty", "reference", "literal", "unclassified"])
    );

    let inputs = [
        (
            "<settings><servers><server><id>CANARY</id><password>${env.CANARY}</password></server></servers></settings>",
            "maven_settings", json!(["reference"]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>&#36;<!--CANARY-->{env.CANARY}</password></server></servers></settings>",
            "maven_settings", json!(["reference"]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>${env.CANARY}-suffix</password></server></servers></settings>",
            "maven_settings", json!(["unclassified"]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><username>CANARY</username><configuration><password>CANARY</password></configuration></server></servers></settings>",
            "maven_settings", json!([]),
        ),
        (
            "<settings xmlns='http://maven.apache.org/SETTINGS/1.0.0' />",
            "maven_settings", json!([]),
        ),
        ("<other><password>CANARY</password></other>", "xml_document", json!(["literal"])),
        ("<settings><password>CANARY</password></settings>", "xml_document", json!(["literal"])),
        (
            "<settings xmlns='urn:CANARY'><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings>",
            "xml_document", json!(["literal"]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY</password><password>CANARY</password></server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            r#"<?xml version="1.0" version="2.0"?><settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings>"#,
            "malformed", json!([]),
        ),
        (
            r#"<?xml version="1.0" standalone="invalid"?><settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings>"#,
            "malformed", json!([]),
        ),
        (
            r#"<?xml version="1.0" standalone="yes" encoding="UTF-8"?><settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings>"#,
            "malformed", json!([]),
        ),
        (
            "<!DOCTYPE settings [<!ENTITY x 'CANARY'>]><settings><servers><server><id>CANARY</id><password>&x;</password></server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY</password><configuration><ignored>&CANARY;</ignored></configuration></server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password xmlns='urn:CANARY'>CANARY</password></server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY<child /></password></server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY</server></servers></settings>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers>",
            "malformed", json!([]),
        ),
        (
            "<settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings><settings />",
            "malformed", json!([]),
        ),
    ];
    for (index, (input, format, kinds)) in inputs.into_iter().enumerate() {
        let report = classify(input.as_bytes());
        assert_eq!(report["hint"]["format"], format, "case {index}");
        assert_eq!(
            report["hint"]["credential_value_kinds"], kinds,
            "case {index}"
        );
    }

    let utf16 = SETTINGS.replace("UTF-8", "UTF-16");
    for little_endian in [true, false] {
        let mut bytes = if little_endian {
            vec![0xff, 0xfe]
        } else {
            vec![0xfe, 0xff]
        };
        bytes.extend(utf16.encode_utf16().flat_map(|word| {
            if little_endian {
                word.to_le_bytes()
            } else {
                word.to_be_bytes()
            }
        }));
        assert_eq!(classify(&bytes), report);
    }

    for suffix in [
        format!("<ignored>{}</ignored>", "<x/>".repeat(1024)),
        format!("{}{}", "<x>".repeat(17), "</x>".repeat(17)),
        format!("<proxies>{}</proxies>", "<proxy/>".repeat(129)),
        format!(
            "<proxies><proxy><password>{}</password></proxy></proxies>",
            "a".repeat(1025)
        ),
    ] {
        let input = format!("<settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers>{suffix}</settings>");
        assert!(input.len() < 8192);
        let report = classify(input.as_bytes());
        assert_eq!(report["hint"]["format"], "document_limit");
        assert_eq!(report["hint"]["credential_value_kinds"], json!([]));
    }
}

#[test]
fn tracked_maven_impact_replays_after_the_source_changes() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    let root = fixture.0.join("source");
    for directory in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let settings = root.join("a-CANARY");
    let other = root.join("b-CANARY");
    fs::write(&settings, SETTINGS).unwrap();
    fs::write(&other, "<configuration><password>CANARY</configuration>").unwrap();
    let [db, keys, root, settings, other] =
        [&db, &keys, &root, &settings, &other].map(|path| path.to_str().unwrap());
    let capture = [db, keys, "domain.synthetic", "maven-capture"];
    let at = "2099-06-02T00:00:00Z";
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &capture,
        &["--", root],
    ]
    .concat()));
    accepted(cli(&[
        &["observe-occurrence-formats"][..],
        &capture,
        &[
            at,
            "--",
            "occ.00000",
            "settings",
            settings,
            "occ.00001",
            "other",
            other,
        ],
    ]
    .concat()));
    let ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":43,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":67,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = pipe(
        &[&["lineage-snapshot"][..], &capture].concat(),
        &declarations,
    );
    pipe(&[&["put-lineage"][..], &capture].concat(), &lineage);
    let impact = |label, flags: &[&str]| {
        accepted(cli(&[
            &["capture-format-impact"][..],
            &capture,
            &[label, "--as-of", "2099-06-03T00:00:00Z"],
            flags,
        ]
        .concat()))
    };
    let report = impact("maven-settings", &[]);
    let value: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(value["result"]["workloads"], json!([43]));
    let references: Value =
        serde_json::from_slice(&impact("credential-value-reference", &[])).unwrap();
    assert_eq!(references["result"]["workloads"], json!([43]));
    let portable = impact("maven-settings", &["--snapshot"]);
    assert!(Snapshot::decode(&portable).is_some());
    fs::write(
        settings,
        "<settings><servers><server><id>CANARY</id><password>CANARY</password></server></servers></settings>",
    ).unwrap();
    assert_eq!(impact("maven-settings", &[]), report);
    assert_eq!(pipe(&["from-capture-format-impact"], &portable), report);

    let after = [db, keys, "domain.synthetic", "maven-after"];
    pipe(
        &[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &after,
            &["--", root],
        ]
        .concat(),
        b"",
    );
    pipe(
        &[
            &["observe-occurrence-formats"][..],
            &after,
            &[
                "2099-06-04T00:00:00Z",
                "--",
                "occ.00000",
                "changed-settings",
                settings,
                "occ.00001",
                "after-other",
                other,
            ],
        ]
        .concat(),
        b"",
    );
    let later_ns = timestamp("2099-06-04T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let later_declarations = json!([
        {"workload":84,"occurrence":0,"observed_ns":later_ns,"valid_from_ns":later_ns},
        {"workload":69,"occurrence":1,"observed_ns":later_ns,"valid_from_ns":later_ns}
    ]);
    let after_references = pipe(
        &[&["lineage-snapshot"][..], &after].concat(),
        &serde_json::to_vec(&later_declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &after].concat(), &after_references);
    let after_format: Value = serde_json::from_slice(&pipe(
        &[
            &["capture-format-impact"][..],
            &after,
            &["maven-settings", "--as-of", "2099-06-04T00:00:00Z"],
        ]
        .concat(),
        b"",
    ))
    .unwrap();
    assert_eq!(after_format["result"]["workloads"], json!([84]));
    let query = serde_json::to_vec(&json!({
        "schema_version":1,
        "label":"credential-value-reference",
        "earlier":{"run":"maven-capture","as_of":"2099-06-03T00:00:00Z"},
        "later":{"run":"maven-after","as_of":"2099-06-04T00:00:00Z"},
        "alignment":{"workloads":[{"earlier":43,"later":84},{"earlier":67,"later":69}]}
    }))
    .unwrap();
    let args = [
        "compare-capture-format-impact",
        "--catalog",
        db,
        keys,
        "domain.synthetic",
    ];
    let compared = pipe(&args, &query);
    let result: Value = serde_json::from_slice(&compared).unwrap();
    assert_eq!(
        result["result"]["workloads"][0]["outcome"],
        "recorded_earlier_only"
    );
    assert_eq!(result["result"]["workloads"][1]["outcome"], "inconclusive");
    let snapshot = pipe(&[&args[..], &["--snapshot"]].concat(), &query);
    assert_eq!(
        pipe(&["from-capture-format-impact-comparison"], &snapshot),
        compared
    );
}

#[test]
fn maven_lineage_preserves_key_roles_and_recorded_consumers() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    let root = fixture.0.join("source");
    for directory in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
    }
    let first = root.join("a-CANARY");
    let settings = root.join("b-CANARY");
    let second = root.join("c-CANARY");
    let unrelated = root.join("d-CANARY");
    let alias = root.join("e-CANARY");
    for path in [&first, &second] {
        fs::write(path, "-----BEGIN PRIVATE KEY-----\nCANARY\n").unwrap();
    }
    fs::write(&unrelated, "Synthetic unrelated file").unwrap();
    std::os::unix::fs::symlink(&second, &alias).unwrap();
    fs::write(
        &settings,
        format!(r#"<settings><servers>
            <server><id>CANARY-1</id><privateKey>a-CANARY</privateKey><passphrase>CANARY</passphrase></server>
            <server><id>CANARY-2</id><configuration><privateKey>d-CANARY</privateKey></configuration></server>
            <server><id>CANARY-3</id><privateKey>{}</privateKey></server>
            <server><id>CANARY-4</id><privateKey>${{user.home}}/CANARY</privateKey></server>
            <server><id>CANARY-5</id><privateKey>unselected-CANARY</privateKey></server>
            <server><id>CANARY-6</id><privateKey /></server>
            <server><id>CANARY-7</id><privateKey>../CANARY</privateKey></server>
            <server><id>CANARY-8</id><privateKey>{}</privateKey></server>
            </servers></settings>"#, first.display(), second.display()),
    ).unwrap();
    let [db, keys, root, settings, first, second, unrelated, alias] = [
        &db, &keys, &root, &settings, &first, &second, &unrelated, &alias,
    ]
    .map(|path| path.to_str().unwrap());
    let at = "2099-06-02T00:00:00Z";
    let args = [
        "synthetic-maven-lineage",
        at,
        "--base",
        root,
        settings,
        "--",
        second,
        first,
        unrelated,
    ];
    let direct = accepted(cli(&args));
    let value: Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(value["schema_version"], 13);
    assert_eq!(
        value["maven_server_files"],
        json!({
            "servers":8,
            "keys":[
                {"server":1,"private_key":{"status":"selected","occurrence":2}},
                {"server":3,"private_key":{"status":"selected","occurrence":2}},
                {"server":4,"private_key":{"status":"deferred"}},
                {"server":5,"private_key":{"status":"unselected"}},
                {"server":6,"private_key":{"status":"empty"}},
                {"server":7,"private_key":{"status":"deferred"}},
                {"server":8,"private_key":{"status":"selected","occurrence":1}}
            ]
        })
    );
    let lineage = FormatLineage::decode(&direct).unwrap();
    assert_eq!(lineage.reference_count(), 3);
    let graph = lineage.graph().unwrap();
    for server in [1, 3] {
        assert!(graph.graph().relationships.iter().any(|edge| {
            edge.from_id == format!("workload.{server}") && edge.to_id == "sample.02"
        }));
    }
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|observation| { observation.rule_id == "synthetic.maven-private-key-file.v1" }));
    let no_base: Value =
        serde_json::from_slice(&accepted(cli(&[&args[..2], &args[4..]].concat()))).unwrap();
    assert_eq!(
        no_base["maven_server_files"]["keys"][0]["private_key"]["status"],
        "deferred"
    );
    assert_eq!(
        no_base["maven_server_files"]["keys"][1]["private_key"]["status"],
        "selected"
    );
    refused(cli(&[&args[..], &[alias]].concat()));
    refused(cli(&[&args[..], &[first]].concat()));
    fs::remove_file(alias).unwrap();
    for (pointer, replacement) in [
        ("/maven_server_files/servers", json!(7)),
        ("/maven_server_files/keys/0/server", json!(3)),
        (
            "/maven_server_files/keys/0/private_key",
            json!({"status":"selected","occurrence":0}),
        ),
        (
            "/maven_server_files/keys/0/private_key",
            json!({"status":"selected","occurrence":2,"path":"CANARY"}),
        ),
        ("/references", json!([])),
    ] {
        let mut malformed = value.clone();
        *malformed.pointer_mut(pointer).unwrap() = replacement;
        refused(invoke(
            &["from-format-lineage", "maven-coverage"],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    let coverage: Value =
        serde_json::from_slice(&pipe(&["from-format-lineage", "maven-coverage"], &direct)).unwrap();
    assert_eq!(coverage["result"]["matched_references"], 3);

    let domain = [db, keys, "domain.synthetic"];
    let scan = [db, keys, "domain.synthetic", "tracked-maven"];
    let report = [db, keys, "domain.synthetic", "maven-report"];
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scan,
        &["--", root],
    ]
    .concat()));
    let observe = |selection: &[&str]| {
        invoke(
            &[
                &["observe-occurrence-maven-lineage"][..],
                &scan,
                &[at, "--base", root, "--"],
                selection,
            ]
            .concat(),
            b"",
        )
    };
    let selection = [
        "occ.00001",
        settings,
        "occ.00002",
        second,
        "occ.00000",
        first,
        "occ.00003",
        unrelated,
    ];
    let recorded = accepted(observe(&selection));
    let lineage = FormatLineage::decode(&recorded).unwrap();
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [1, 2, 0, 3]);
    assert_eq!(
        serde_json::from_slice::<Value>(&recorded).unwrap()["schema_version"],
        14
    );
    let mut wrong_order = selection;
    wrong_order.swap(3, 5);
    refused(observe(&wrong_order));

    let archive = |operation, input: &[u8]| pipe(&[&[operation][..], &report].concat(), input);
    let format = pipe(&["from-format-lineage", "snapshot"], &recorded);
    archive("put-format", &format);
    archive("put-format-lineage", &recorded);
    fs::write(first, "changed synthetic file").unwrap();
    refused(observe(&selection));
    assert_eq!(
        FormatLineage::decode(&archive("get-format-lineage", b"")).unwrap(),
        lineage
    );
    let exported = pipe(
        &[
            &["export-format-lineage-source"][..],
            &domain,
            &["maven-report", "81"],
        ]
        .concat(),
        b"",
    );
    assert_eq!(Source::decode(&exported).unwrap().lineage(), &lineage);
    let coverage: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage-source", "maven-coverage"],
        &exported,
    ))
    .unwrap();
    assert_eq!(coverage["result"]["source_inventory"]["scan_run"], 81);
    assert_eq!(
        coverage["result"]["maven_server_files"],
        value["maven_server_files"]
    );

    let earlier_at = "2099-06-01T00:00:00Z";
    let later_at = "2099-06-03T00:00:00Z";
    let ns = |time| timestamp(time).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = json!([
        {"workload":10,"occurrence":1,"observed_ns":ns(earlier_at),"valid_from_ns":ns(earlier_at)},
        {"workload":11,"occurrence":0,"observed_ns":ns(earlier_at),"valid_from_ns":ns(earlier_at),"valid_to_ns":ns(later_at)},
        {"workload":12,"occurrence":2,"observed_ns":ns(later_at),"valid_from_ns":ns(earlier_at)},
        {"workload":88,"occurrence":3,"observed_ns":ns(earlier_at),"valid_from_ns":ns(earlier_at)}
    ]);
    let batch = pipe(
        &[&["lineage-snapshot"][..], &scan].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &scan].concat(), &batch);

    let request = json!({"schema_version":1});
    let review = |request: Value| {
        pipe(
            &[&["review-maven-workloads"][..], &report, &["--snapshot"]].concat(),
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let snapshot = review(request.clone());
    let saved = Review::decode(&snapshot).unwrap();
    let workloads = saved.report().unwrap();
    assert_eq!(workloads.reference_coverage.declared, 4);
    assert_eq!(workloads.reference_coverage.receipt, Some(1));
    assert_eq!(
        workloads
            .files
            .iter()
            .map(|file| file.ordinal)
            .collect::<Vec<_>>(),
        [1, 2, 0]
    );
    assert_eq!(workloads.files[0].declarations.active[0].workload(), 10);
    assert_eq!(workloads.files[1].declared_after_known_at, 1);
    assert_eq!(workloads.files[2].declarations.active[0].workload(), 11);
    assert_eq!(
        workloads.files[2]
            .settings
            .iter()
            .map(|setting| setting.server)
            .collect::<Vec<_>>(),
        [1, 3]
    );
    assert!(workloads.server_links_effective);
    let graph = saved.graph().unwrap();
    assert!(!graph
        .graph()
        .nodes
        .iter()
        .any(|node| node.id() == "workload.consumer.88"));
    let direct = pipe(
        &[&["review-maven-workloads"][..], &report].concat(),
        &serde_json::to_vec(&request).unwrap(),
    );
    assert_eq!(pipe(&["from-maven-workload-review"], &snapshot), direct);
    refused(invoke(&["from-kubeconfig-workload-review"], &snapshot));

    let early = review(json!({"schema_version":1,"effective_at":earlier_at}));
    let early = Review::decode(&early).unwrap();
    assert!(!early.report().unwrap().server_links_effective);
    assert!(early
        .graph()
        .unwrap()
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.from_id.starts_with("workload.consumer.")));
    let late = review(json!({"schema_version":1,"effective_at":later_at,"known_at":later_at}));
    let late = Review::decode(&late).unwrap();
    let late = late.report().unwrap();
    assert_eq!(late.files[1].declarations.active[0].workload(), 12);
    assert_eq!(late.files[2].declarations.ended, 1);
}
