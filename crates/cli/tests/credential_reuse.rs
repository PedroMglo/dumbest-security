#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::Write,
    os::unix::fs::{symlink, DirBuilderExt},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const AT: &str = "2026-03-01T00:00:00Z";
const SECRET: &[u8] = b"SYNTHETIC-CANARY-VALUE";
type FixtureRecord<'a> = (u16, u16, u16, &'a str, &'a [u8]);

fn framed(records: &[FixtureRecord<'_>]) -> Vec<u8> {
    let specimens = records
        .iter()
        .map(|&(scope, asset, ordinal, kind, value)| {
            json!({"scope":scope,"asset":asset,"ordinal":ordinal,"kind":kind,"size":value.len()})
        })
        .collect::<Vec<_>>();
    let mut input = serde_json::to_vec(&json!({"schema_version":1,"specimens":specimens})).unwrap();
    input.push(b'\n');
    for &(_, _, _, _, value) in records {
        input.extend_from_slice(value);
    }
    input
}

fn cli() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    command.env_clear();
    command
}

fn pipe(query: &[&str], input: &[u8]) -> Output {
    invoke(&["synthetic-credential-reuse", AT], query, input)
}

fn invoke(base: &[&str], query: &[&str], input: &[u8]) -> Output {
    let mut child = cli()
        .args(base)
        .args(query)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn accepted(output: Output) -> Value {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY"));
    serde_json::from_str(text).unwrap()
}

fn refused(output: Output) {
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(output.stderr, b"{\"error\":\"query_failed\"}\n");
}

#[test]
fn reports_scoped_exact_equality_without_merging_assets_or_propagating_impact() {
    let fixture = framed(&[
        (700, 901, 1, "password", SECRET),
        (700, 902, 1, "password", SECRET),
        (700, 901, 2, "password", SECRET),
        (701, 901, 1, "password", SECRET),
        (700, 903, 1, "token", SECRET),
        (700, 904, 1, "password", b"SYNTHETIC-CANARY-VALUE\0"),
    ]);
    let result = accepted(pipe(&["matches"], &fixture));
    assert_eq!(result["synthetic"], true);
    let matched = result["result"]["matches"].as_array().unwrap();
    assert_eq!(matched.len(), 3);
    for (edge, (from, to)) in matched
        .iter()
        .zip([("01", "00"), ("02", "00"), ("02", "01")])
    {
        assert_eq!(edge["from_id"], format!("version.{from}"));
        assert_eq!(edge["to_id"], format!("version.{to}"));
        assert_eq!(edge["relation"], "REUSES_VALUE_OF");
        assert_eq!(edge["confidence"], "confirmed");
        assert_eq!(edge["observed_at"], AT);
        assert_eq!(
            edge["observation_ids"],
            json!([
                format!("comparison.{from}.{to}"),
                format!("observation.{to}"),
                format!("observation.{from}")
            ])
        );
        assert!(edge.get("valid_from").is_none() && edge.get("valid_to").is_none());
    }

    let overview = accepted(pipe(&["overview"], &fixture));
    assert_eq!(overview["result"]["inventory"]["assets"], 5);
    assert_eq!(overview["result"]["inventory"]["versions"], 6);
    assert_eq!(overview["result"]["inventory"]["sources"], 2);
    assert_eq!(overview["result"]["runs"]["partial"], 2);
    assert_eq!(overview["result"]["relationships"]["confirmed"], 3);

    let catalog = accepted(pipe(&["catalog"], &fixture));
    let observations = catalog["result"]["observations"].as_array().unwrap();
    assert_eq!(
        observations
            .iter()
            .filter(|o| o["rule_id"] == "synthetic-credential-exact-match.v1")
            .count(),
        3
    );
    assert!(!catalog.to_string().contains("901"));

    let lineage = accepted(pipe(&["lineage", "version.00", "--as-of", AT], &fixture));
    let links = lineage["result"]["links"].as_array().unwrap();
    assert!(links
        .iter()
        .any(|link| link["relationship_id"] == "reuse.01.00"));
    assert!(links
        .iter()
        .any(|link| link["relationship_id"] == "reuse.02.00"));
    let earlier = accepted(pipe(
        &["lineage", "version.00", "--as-of", "2026-02-28T23:59:59Z"],
        &fixture,
    ));
    assert_eq!(earlier["result"]["links"], json!([]));

    let impact = accepted(pipe(&["impact", "version.00"], &fixture));
    assert!(impact["result"]["links"]
        .as_array()
        .unwrap()
        .iter()
        .all(|link| link["kind"] == "structure"));
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .all(|reach| reach["id"] != "version.01"));
}

#[test]
fn enforces_frame_bounds_and_rejects_conflicting_declarations() {
    let fixture = framed(&[(1, 1, 1, "password", SECRET)]);
    let long_value = [b'x'; 513];
    let cases = [
        framed(&[]),
        framed(&[(0, 1, 1, "token", SECRET)]),
        framed(&[(1, 1, 1, "password", b"")]),
        framed(&[(1, 1, 1, "password", &long_value)]),
        framed(&[(1, 1, 1, "password", SECRET), (1, 1, 1, "password", SECRET)]),
        framed(&[(1, 1, 1, "password", SECRET), (1, 1, 2, "token", SECRET)]),
        framed(&[(1, 1, 1, "private_key", SECRET)]),
        fixture[..fixture.len() - 1].to_vec(),
        [fixture.as_slice(), b"\0"].concat(),
        [vec![b' '; 8192].as_slice(), &fixture].concat(),
        vec![b'x'; ds_discovery::credential_reuse::MAX_INPUT + 1],
        b"[1,[]]\n".to_vec(),
        b"{\"schema_version\":1,\"specimens\":[[1,1,1,\"token\",1]]}\nx".to_vec(),
        b"{\"schema_version\":1,\"schema_version\":1,\"specimens\":[]}\n".to_vec(),
        b"{\"schema_version\":2,\"specimens\":[{\"scope\":1,\"asset\":1,\"ordinal\":1,\"kind\":\"token\",\"size\":1}]}\nx".to_vec(),
        b"{\"schema_version\":1,\"specimens\":[{\"scope\":1,\"asset\":1,\"ordinal\":1,\"kind\":\"token\",\"size\":1,\"path\":\"SYNTHETIC-CANARY\"}]}\nx".to_vec(),
    ];
    for bytes in cases {
        refused(pipe(&["matches"], &bytes));
    }
    refused(pipe(&["matches", "extra"], &fixture));
    let full_value = [b'z'; 512];
    let many = (1..=65)
        .map(|asset| (1, asset, 1, "token", full_value.as_slice()))
        .collect::<Vec<_>>();
    refused(pipe(&["matches"], &framed(&many)));
    let result = accepted(pipe(&["overview"], &framed(&many[..64])));
    assert_eq!(result["result"]["relationships"]["confirmed"], 2016);
    let dense = pipe(&["snapshot"], &framed(&many[..64]));
    assert!(dense.status.success());
    assert!(dense.stdout.len() <= ds_domain::credential_reuse::MAX_SNAPSHOT_BYTES);
    let restored = invoke(
        &["from-credential-reuse-snapshot"],
        &["overview"],
        &dense.stdout,
    );
    assert_eq!(accepted(restored), result);
}

#[test]
fn reopens_redacted_snapshots_and_refuses_impossible_groups() {
    let fixture = framed(&[
        (700, 901, 1, "password", SECRET),
        (700, 902, 1, "password", SECRET),
        (700, 903, 1, "password", SECRET),
        (701, 901, 1, "password", SECRET),
        (700, 904, 1, "token", SECRET),
    ]);
    let raw = pipe(&["snapshot"], &fixture);
    let snapshot = accepted(raw.clone());
    assert_eq!(snapshot["slots"][1]["representative"], 0);
    assert_eq!(snapshot["slots"][3]["representative"], 3);
    assert_eq!(snapshot["slots"][4]["representative"], 4);
    assert!(!snapshot.to_string().contains("901"));
    assert!(snapshot["slots"][0].get("size").is_none());

    let from = ["from-credential-reuse-snapshot"];
    for query in [
        &["matches"][..],
        &["catalog"],
        &["overview"],
        &["lineage", "version.00", "--as-of", AT],
        &["impact", "version.00"],
    ] {
        assert_eq!(
            accepted(invoke(&from, query, &raw.stdout)),
            accepted(pipe(query, &fixture))
        );
    }

    let mut cross_scope = snapshot.clone();
    cross_scope["slots"][3]["representative"] = 0.into();
    let mut cross_kind = snapshot.clone();
    cross_kind["slots"][4]["representative"] = 0.into();
    let mut chain = snapshot.clone();
    chain["slots"][2]["representative"] = 1.into();
    let mut forward = snapshot.clone();
    forward["slots"][0]["representative"] = 2.into();
    let mut duplicate = snapshot.clone();
    duplicate["slots"][1]["asset"] = 0.into();
    let mut absent_asset = snapshot.clone();
    absent_asset["slots"][0]["asset"] = 7.into();
    let mut unknown_scope = snapshot.clone();
    unknown_scope["slots"][0]["scope"] = 7.into();
    let mut raw_value = snapshot;
    raw_value["slots"][0]["value"] = "SYNTHETIC-CANARY".into();
    for invalid in [
        cross_scope,
        cross_kind,
        chain,
        forward,
        duplicate,
        absent_asset,
        unknown_scope,
        raw_value,
    ] {
        refused(invoke(
            &from,
            &["matches"],
            &serde_json::to_vec(&invalid).unwrap(),
        ));
    }
    refused(invoke(&from, &["matches"], &[b'x'; 8193]));
}

struct FixtureDir(PathBuf);

impl Drop for FixtureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn attach_workloads(db: &str, keys: &str, run: &str, declarations: &[Value]) {
    let lineage = invoke(
        &["lineage-snapshot", db, keys, "domain.synthetic", run],
        &[],
        &serde_json::to_vec(declarations).unwrap(),
    );
    assert!(lineage.status.success());
    accepted(invoke(
        &["put-lineage", db, keys, "domain.synthetic", run],
        &[],
        &lineage.stdout,
    ));
}

#[test]
fn compares_all_64_approved_files_in_one_sealed_worker() {
    use ds_domain::credential_reuse::{ReuseSnapshot, MAX_RECORDS, MAX_SNAPSHOT_BYTES};

    let fixture = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-reuse-full-capture-{}", std::process::id())),
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&fixture.0)
        .unwrap();
    let db = fixture.0.join("catalog");
    let keys = fixture.0.join("keys");
    for path in [&db, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let domain = "domain.synthetic";
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let mut args = Vec::new();
    for capture in ["earlier", "later"] {
        let root = fixture.0.join(capture);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        args.push("--".into());
        for ordinal in 0..MAX_RECORDS / 2 {
            let path = root.join(format!("{ordinal:02}-CANARY"));
            let specimen: &[u8] = if capture == "later" && ordinal % 2 == 0 {
                br"app.api.token=CA\u004eARY-same"
            } else {
                br#"{"token":"CANARY-same"}"#
            };
            fs::write(&path, specimen).unwrap();
            args.extend([
                format!("occ.{ordinal:05}"),
                "token".into(),
                path.into_os_string().into_string().unwrap(),
            ]);
        }
        accepted(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--record-move-evidence",
                    "--save",
                    db,
                    keys,
                    domain,
                    capture,
                    root.to_str().unwrap(),
                ])
                .output()
                .unwrap(),
        );
    }
    let reply = cli()
        .args([
            "compare-occurrence-credentials",
            db,
            keys,
            domain,
            "earlier",
            "later",
            "2099-06-03T00:00:00Z",
            "--snapshot",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(accepted(reply.clone())["schema_version"], 3);
    assert!(reply.stdout.len() <= MAX_SNAPSHOT_BYTES);
    let report = ReuseSnapshot::decode(&reply.stdout).unwrap();
    assert_eq!(
        report.recorded_report().unwrap().matches.len(),
        (MAX_RECORDS / 2).pow(2)
    );
    assert_eq!(report.recorded_occurrence(MAX_RECORDS - 1), Some((2, 31)));
    accepted(invoke(
        &["put-reuse", db, keys, domain, "all-recorded"],
        &[],
        &reply.stdout,
    ));
    let all = accepted(invoke(
        &["reuse-review", db, keys, domain, "all-recorded"],
        &["--recorded"],
        b"",
    ));
    assert_eq!(all["through"], 0);
    let all =
        ds_domain::credential_reuse::review::Review::decode(&serde_json::to_vec(&all).unwrap())
            .unwrap();
    assert_eq!(all.bindings().len(), MAX_RECORDS);
    assert_eq!(all.pairs().count(), (MAX_RECORDS / 2).pow(2));
    assert_eq!(all.matches().count(), 0);
    let reference_limit = ds_domain::scan_lineage::MAX_REFERENCES;
    for (run, slot) in [("earlier", 0), ("later", (MAX_RECORDS / 2) as u8)] {
        let captured = report.specimen_observed_ns(slot).unwrap();
        let declarations: Vec<_> = (0..reference_limit)
            .map(|index| {
                json!({
                "workload":index / (MAX_RECORDS / 2) + 1, "occurrence":index % (MAX_RECORDS / 2),
                    "observed_ns":captured, "valid_from_ns":captured,
                })
            })
            .collect();
        attach_workloads(db, keys, run, &declarations);
    }
    let dense = invoke(
        &["reuse-review", db, keys, domain, "all-recorded"],
        &["--recorded", "--with-references"],
        b"",
    );
    assert!(dense.status.success());
    assert!(dense.stdout.len() <= ds_domain::credential_reuse::review::MAX_BYTES);
    let rotation = accepted(invoke(
        &["from-reuse-review"],
        &["rotation", "0"],
        &dense.stdout,
    ));
    let rotation = &rotation["result"];
    assert_eq!(rotation["peers"].as_array().unwrap().len(), MAX_RECORDS - 1);
    assert_eq!(
        rotation["peers"][0]["equality"],
        json!({"basis":"shared_comparison","witness_slot":32})
    );
    assert_eq!(
        rotation["peers"][31]["equality"],
        json!({"basis":"compared"})
    );
    let workloads = rotation["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 8);
    assert!(workloads
        .iter()
        .all(|workload| workload["declarations"].as_array().unwrap().len() == 32));
    let later = accepted(invoke(
        &["from-reuse-review"],
        &["rotation", "63"],
        &dense.stdout,
    ));
    assert_eq!(
        later["result"]["peers"][0]["equality"],
        json!({"basis":"compared"})
    );
    assert_eq!(
        later["result"]["peers"][32]["equality"],
        json!({"basis":"shared_comparison","witness_slot":0})
    );
    let dense = ds_domain::credential_reuse::review::Review::decode(&dense.stdout).unwrap();
    assert_eq!(dense.pairs().count(), (MAX_RECORDS / 2).pow(2));
    for capture in dense.workload_report().unwrap().captures {
        assert_eq!(capture.coverage.declared, reference_limit);
        assert_eq!(capture.occurrences.len(), MAX_RECORDS / 2);
        assert_eq!(
            capture
                .occurrences
                .iter()
                .map(|item| item.references.active.len())
                .sum::<usize>(),
            reference_limit
        );
    }
}

fn review_recorded_workloads(
    db: &str,
    keys: &str,
    review: &[&str],
    snapshot: &[u8],
    pairs: &Value,
) -> Output {
    let snapshot = ds_domain::credential_reuse::ReuseSnapshot::decode(snapshot).unwrap();
    let earlier_ns = snapshot.specimen_observed_ns(0).unwrap();
    let later_ns = snapshot.specimen_observed_ns(3).unwrap();
    let compared_at = snapshot.recorded_report().unwrap().compared_at;
    let compared_ns = chrono::DateTime::parse_from_rfc3339(compared_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    attach_workloads(
        db,
        keys,
        "first",
        &[
            json!({"workload":7,"occurrence":0,"observed_ns":earlier_ns+1,"valid_from_ns":earlier_ns}),
            json!({"workload":8,"occurrence":0,"observed_ns":earlier_ns,"valid_from_ns":earlier_ns-1,"valid_to_ns":earlier_ns}),
            json!({"workload":9,"occurrence":1,"observed_ns":earlier_ns,"valid_from_ns":earlier_ns+1}),
            json!({"workload":10,"occurrence":2,"observed_ns":earlier_ns,"valid_from_ns":earlier_ns}),
            json!({"workload":11,"occurrence":1,"observed_ns":compared_ns+1,"valid_from_ns":earlier_ns}),
        ],
    );
    let one_batch = invoke(review, &["--recorded", "--with-references"], b"");
    assert_eq!(
        accepted(one_batch.clone())["workload_references"]["through"],
        1
    );
    let one_sided = accepted(invoke(
        &["from-reuse-review"],
        &["rotation", "3"],
        &one_batch.stdout,
    ));
    assert_eq!(
        one_sided["result"]["target"]["references"]["status"],
        "no_receipt"
    );
    assert_eq!(one_sided["result"]["workloads"][0]["capture"], 1);
    assert!(one_sided["result"]["review"]
        .as_array()
        .unwrap()
        .contains(&json!("resolve_coverage_gaps")));
    attach_workloads(
        db,
        keys,
        "second",
        &[
            json!({"workload":7,"occurrence":0,"observed_ns":later_ns,"valid_from_ns":later_ns}),
            json!({"workload":12,"occurrence":1,"observed_ns":later_ns,"valid_from_ns":later_ns}),
            json!({"workload":13,"occurrence":3,"observed_ns":later_ns,"valid_from_ns":later_ns}),
        ],
    );
    let with_workloads = invoke(review, &["--recorded", "--with-references"], b"");
    let wire = accepted(with_workloads.clone());
    assert_eq!(wire["schema_version"], 3);
    assert_eq!(wire["workload_references"]["through"], 2);
    let replay = accepted(invoke(&["from-reuse-review"], &[], &with_workloads.stdout));
    assert_eq!(&replay["result"]["pairs"], pairs);
    let workloads = &replay["result"]["workloads"];
    assert_eq!(workloads["known_at"], compared_at);
    let first = &workloads["captures"][0];
    let second = &workloads["captures"][1];
    assert_eq!(first["capture"], 1);
    assert_eq!(second["capture"], 2);
    assert_eq!(first["coverage"], json!({"receipt":1,"declared":5}));
    assert_eq!(second["coverage"], json!({"receipt":2,"declared":3}));
    assert_eq!(first["occurrences"].as_array().unwrap().len(), 2);
    assert_eq!(second["occurrences"].as_array().unwrap().len(), 2);
    assert_eq!(
        first["occurrences"][0]["references"]["active"][0]["workload"],
        7
    );
    assert_eq!(first["occurrences"][0]["references"]["ended"], 1);
    assert_eq!(
        first["occurrences"][1]["references"]["not_yet_effective"],
        1
    );
    assert_eq!(first["occurrences"][1]["observed_after_comparison"], 1);
    assert_eq!(
        second["occurrences"][0]["references"]["active"][0]["workload"],
        7
    );
    assert_eq!(
        second["occurrences"][1]["references"]["active"][0]["workload"],
        12
    );
    assert_eq!(
        invoke(review, &["--recorded", "--references-through", "1"], b"").stdout,
        one_batch.stdout
    );
    refused(invoke(
        review,
        &["--recorded", "--references-through", "3"],
        b"",
    ));
    refused(invoke(
        review,
        &["--with-references", "--bind", "0", "1", "--bind", "3", "2"],
        b"",
    ));
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/workload_references/through", json!(1)),
        ("/workload_references/earlier/capture", json!(2)),
        ("/workload_references/later/batch/summary/receipt", json!(1)),
        (
            "/workload_references/earlier/batch/items/0/occurrence",
            json!(2),
        ),
        (
            "/workload_references/earlier/batch/items/0/observed_ns",
            json!(earlier_ns - 1),
        ),
        (
            "/workload_references/earlier/batch/items/0/valid_to_ns",
            json!(earlier_ns - 1),
        ),
    ] {
        let mut malformed = wire.clone();
        let (parent, name) = field.rsplit_once('/').unwrap();
        malformed.pointer_mut(parent).unwrap()[name] = invalid;
        refused(invoke(
            &["from-reuse-review"],
            &[],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    with_workloads
}

#[test]
fn compares_literals_bound_to_exact_recorded_file_occurrences() {
    let fixture = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-recorded-reuse-{}", std::process::id())),
    );
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&fixture.0)
        .unwrap();
    let db = fixture.0.join("catalog");
    let keys = fixture.0.join("keys");
    let before = fixture.0.join("before");
    let after = fixture.0.join("after");
    for path in [&db, &keys, &before, &after] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    const DOMAIN: &str = "domain.synthetic";
    const COMPARED: &str = "2099-06-03T00:00:00Z";
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());

    let create = |root: &Path, contents: &[&[u8]]| -> Vec<PathBuf> {
        contents
            .iter()
            .enumerate()
            .map(|(index, content)| {
                let path = root.join(format!("{index:02}-CANARY"));
                fs::write(&path, content).unwrap();
                path
            })
            .collect()
    };
    let a = create(
        &before,
        &[
            br#"{"DB_PASSWORD":"CANARY-same"}"#,
            b"//registry-CANARY.invalid/team/:_authToken=CANARY-same # synthetic note",
            b"PASSWORD=CANARY-only-earlier",
        ],
    );
    let b = create(
        &after,
        &[
            b"PASSWORD='CANARY-same'",
            br#"{"token":"CANARY-same"}"#,
            br#"{"api_token":"CANARY-different"}"#,
            br#"{"token":"CANARY-same","other_token":"CANARY-same"}"#,
        ],
    );
    for (run, root) in [("first", &before), ("second", &after)] {
        accepted(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--record-move-evidence",
                    "--save",
                    db,
                    keys,
                    DOMAIN,
                    run,
                    root.to_str().unwrap(),
                ])
                .output()
                .unwrap(),
        );
    }
    let base = [
        "compare-occurrence-credentials",
        db,
        keys,
        DOMAIN,
        "first",
        "second",
        COMPARED,
    ];
    let a: Vec<_> = a.iter().map(|path| path.to_str().unwrap()).collect();
    let b: Vec<_> = b.iter().map(|path| path.to_str().unwrap()).collect();
    let files = [
        "--",
        "occ.00000",
        "password",
        a[0],
        "occ.00001",
        "token",
        a[1],
        "occ.00002",
        "password",
        a[2],
        "--",
        "occ.00000",
        "password",
        b[0],
        "occ.00001",
        "token",
        b[1],
        "occ.00002",
        "token",
        b[2],
    ];
    let run = |options: &[&str], paths: &[&str]| invoke(&[&base[..], options].concat(), paths, b"");
    let direct = accepted(run(&[], &files));
    let portable = run(&["--snapshot"], &files);
    let report = accepted(portable.clone());
    assert_eq!(report["schema_version"], 3);
    assert_eq!(
        report["recorded_origins"],
        json!({
            "earlier":{"sequence":1,"candidates":3,"ordinals":[0,1,2]},
            "later":{"sequence":2,"candidates":4,"ordinals":[0,1,2]},
        })
    );
    let representatives: Vec<_> = report["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|slot| slot["representative"].as_u64().unwrap())
        .collect();
    assert_eq!(representatives, [0, 1, 2, 0, 1, 5]);
    let read = ["from-credential-reuse-snapshot"];
    assert_eq!(
        accepted(invoke(&read, &["matches"], &portable.stdout)),
        direct
    );
    let matches = direct["result"]["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 2);
    assert_eq!(matches[0]["from_id"], "version.03");
    assert_eq!(matches[0]["to_id"], "version.00");
    assert_eq!(matches[1]["from_id"], "version.04");
    assert_eq!(matches[1]["to_id"], "version.01");
    assert_eq!(
        direct["result"]["recorded_matches"],
        json!([
            {"earlier_ordinal":0,"later_ordinal":0,"kind":"password"},
            {"earlier_ordinal":1,"later_ordinal":1,"kind":"token"},
        ])
    );
    let impact = accepted(invoke(&read, &["impact", "version.00"], &portable.stdout));
    assert!(impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .all(|node| node["id"] != "version.03"));

    accepted(invoke(
        &["put-reuse", db, keys, DOMAIN, "recorded"],
        &[],
        &portable.stdout,
    ));
    let reopened = cli()
        .args(["get-reuse", db, keys, DOMAIN, "recorded"])
        .output()
        .unwrap();
    assert_eq!(accepted(reopened), report);
    let export = ["export-reuse-source", db, keys, DOMAIN, "recorded"];
    let bound_source = invoke(&export, &["801", "802"], b"");
    let source =
        ds_domain::credential_reuse::transfer::Source::decode(&bound_source.stdout).unwrap();
    assert_eq!(accepted(bound_source)["report"], report);
    assert_eq!(source.scans()[0].0, 801);
    assert_eq!(source.scans()[0].1.summary().unique_candidates, 3);
    assert_eq!(source.scans()[1].0, 802);
    assert_eq!(source.scans()[1].1.summary().unique_candidates, 4);
    let duplicate = invoke(&export, &["801", "801"], b"");
    assert_eq!(duplicate.status.code(), Some(1));
    assert!(duplicate.stdout.is_empty());
    assert_eq!(
        duplicate.stderr,
        b"{\"error\":\"verified_format_refused\"}\n"
    );
    for (event, scan, occurrence, asset) in [
        ("1", "first", "occ.00000", "7"),
        ("2", "second", "occ.00000", "8"),
        ("3", "second", "occ.00001", "9"),
    ] {
        accepted(
            cli()
                .args([
                    "assign",
                    db,
                    keys,
                    DOMAIN,
                    scan,
                    occurrence,
                    event,
                    "0",
                    asset,
                    "1",
                    "2000-01-01T00:00:00Z",
                ])
                .output()
                .unwrap(),
        );
    }
    let review = ["reuse-review", db, keys, DOMAIN, "recorded"];
    let bound = invoke(&review, &["--bind", "0", "1", "--bind", "3", "2"], b"");
    assert!(bound.status.success());
    let reviewed = accepted(invoke(&["from-reuse-review"], &[], &bound.stdout));
    assert_eq!(
        reviewed["result"]["matches"][0]["relationship"],
        "different_declared_assets"
    );
    let recorded_review = invoke(&review, &["--recorded"], b"");
    let original = accepted(recorded_review.clone());
    assert_eq!(original["schema_version"], 2);
    assert_eq!(original["through"], 3);
    assert_eq!(original["bindings"].as_array().unwrap().len(), 6);
    assert!(original["bindings"][1]["decision"]["declaration"].is_null());
    let analysis = accepted(invoke(&["from-reuse-review"], &[], &recorded_review.stdout));
    assert_eq!(analysis["result"]["matches"], reviewed["result"]["matches"]);
    assert_eq!(
        analysis["result"]["pairs"][1],
        json!({
            "first_slot":1, "second_slot":4, "kind":"token", "relationship":null,
        })
    );
    let with_workloads = review_recorded_workloads(
        db,
        keys,
        &review,
        &portable.stdout,
        &analysis["result"]["pairs"],
    );
    let save = ["put-reuse-review", db, keys, DOMAIN, "recorded"];
    for _ in 0..2 {
        assert_eq!(
            accepted(invoke(&save, &[], &with_workloads.stdout)),
            json!({"stored":true})
        );
    }
    refused(invoke(&save, &[], &recorded_review.stdout));
    let list = accepted(invoke(&["list-reuse-reviews", db, keys, DOMAIN], &[], b""));
    assert_eq!(list["runs"].as_array().unwrap().len(), 1);
    assert_eq!(list["runs"][0]["references_through"], 2);
    assert_eq!(list["runs"][0]["equal_pairs"], 2);
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/bindings/1/slot", json!(2)),
        (
            "/bindings/0/decision/incomplete_source_coverage",
            json!(true),
        ),
        ("/bindings/3/decision/ordinal", json!(1)),
        ("/bindings/3/decision/through", json!(2)),
    ] {
        let mut malformed = original.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        refused(invoke(
            &["from-reuse-review"],
            &[],
            &serde_json::to_vec(&malformed).unwrap(),
        ));
    }
    let mut false_capture = report.clone();
    false_capture["recorded_origins"]["earlier"]["candidates"] = json!(4);
    accepted(invoke(
        &["put-reuse", db, keys, DOMAIN, "wrong-capture"],
        &[],
        &serde_json::to_vec(&false_capture).unwrap(),
    ));
    refused(invoke(
        &["reuse-review", db, keys, DOMAIN, "wrong-capture"],
        &["--recorded"],
        b"",
    ));
    refused(invoke(&review, &["--recorded", "--bind", "0", "1"], b""));
    refused(invoke(
        &review,
        &["--bind", "0", "1", "--bind", "3", "3"],
        b"",
    ));

    let mut tampered: Value = serde_json::from_slice(&bound.stdout).unwrap();
    tampered["report"]["recorded_origins"]["later"]["ordinals"][0] = json!(3);
    refused(invoke(
        &["from-reuse-review"],
        &[],
        &serde_json::to_vec(&tampered).unwrap(),
    ));
    let failed = |paths: &[&str]| {
        let output = run(&[], paths);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"{\"error\":\"verified_format_refused\"}\n");
    };
    failed(&[
        "--",
        "occ.00001",
        "password",
        a[0],
        "--",
        "occ.00000",
        "password",
        b[0],
    ]);
    failed(&[
        "--",
        "occ.00000",
        "token",
        a[1],
        "--",
        "occ.00003",
        "token",
        b[3],
    ]);
    failed(&[
        "--",
        "occ.00001",
        "token",
        a[1],
        "--",
        "occ.00003",
        "token",
        b[3],
    ]);
    failed(&[
        "--",
        "occ.00000",
        "password",
        a[0],
        "occ.00000",
        "password",
        a[0],
        "--",
        "occ.00000",
        "password",
        b[0],
    ]);
    fs::write(b[0], b"PASSWORD='CANARY-edit'").unwrap();
    failed(&files);

    for (event, prior, asset, version, effective) in [
        ("4", "2", "0", "0", "2000-01-02T00:00:00Z"),
        ("5", "4", "9", "2", "2099-06-02T00:00:00Z"),
    ] {
        accepted(
            cli()
                .args([
                    "assign",
                    db,
                    keys,
                    DOMAIN,
                    "second",
                    "occ.00000",
                    event,
                    prior,
                    asset,
                    version,
                    effective,
                ])
                .output()
                .unwrap(),
        );
    }
    let current = invoke(&review, &["--recorded"], b"");
    let page = accepted(current.clone());
    assert_eq!(page["through"], 5);
    let withdrawal = &page["bindings"][3]["decision"]["declaration"]["declaration"];
    assert_eq!(withdrawal["event"], 4);
    assert_eq!(withdrawal["asset"], 0);
    let analysis = accepted(invoke(&["from-reuse-review"], &[], &current.stdout));
    assert_eq!(analysis["result"]["matches"], json!([]));
    assert!(analysis["result"]["pairs"][0]["relationship"].is_null());
    let pinned = ["--recorded", "--through", "3"];
    assert_eq!(invoke(&review, &pinned, b"").stdout, recorded_review.stdout);
    let copy = fixture.0.join("copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    accepted(
        cli()
            .args(["copy", db, keys, DOMAIN, copy, keys])
            .output()
            .unwrap(),
    );
    let archived = invoke(
        &["get-reuse-review", copy, keys, DOMAIN, "recorded"],
        &[],
        b"",
    );
    assert!(archived.status.success());
    assert_eq!(archived.stdout, with_workloads.stdout);
    let reopened = accepted(invoke(&["from-reuse-review"], &[], &archived.stdout));
    assert_eq!(reopened["result"]["workloads"]["through"], 2);
    let rotation = |slot| {
        accepted(invoke(
            &["from-reuse-review"],
            &["rotation", slot],
            &archived.stdout,
        ))["result"]
            .clone()
    };
    let same_value = rotation("0");
    assert_eq!(same_value["read_only"], true);
    assert_eq!(same_value["through"], 3);
    assert_eq!(same_value["target"]["slot"], 0);
    assert_eq!(same_value["peers"][0]["occurrence"]["slot"], 3);
    assert_eq!(
        same_value["peers"][0]["identity_relationship"],
        "different_declared_assets"
    );
    let workloads = same_value["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 2);
    for (index, workload) in workloads.iter().enumerate() {
        assert_eq!(workload["capture"], index + 1);
        assert_eq!(workload["number"], 7);
        assert_eq!(workload["confidence"], "declared");
        assert_eq!(workload["declarations"][0]["slot"], index * 3);
    }
    let unresolved = rotation("1");
    assert!(unresolved["target"]["identity"]["declaration"].is_null());
    assert!(unresolved["peers"][0]["identity_relationship"].is_null());
    assert_eq!(unresolved["workloads"][0]["number"], 12);
    assert_eq!(
        unresolved["target"]["references"]["observed_after_comparison"],
        1
    );
    let unmatched = rotation("2");
    assert_eq!(unmatched["target"]["references"]["status"], "not_projected");
    assert_eq!(unmatched["peers"], json!([]));
    assert_eq!(unmatched["workloads"], json!([]));
    refused(invoke(
        &["from-reuse-review"],
        &["rotation", "6"],
        &archived.stdout,
    ));
    refused(invoke(
        &["from-reuse-review"],
        &["rotation", "0"],
        &bound.stdout,
    ));
    assert_eq!(
        invoke(
            &["reuse-review", copy, keys, DOMAIN, "recorded"],
            &pinned,
            b""
        )
        .stdout,
        recorded_review.stdout
    );
    assert_eq!(
        invoke(
            &["reuse-review", copy, keys, DOMAIN, "recorded"],
            &["--recorded", "--through", "3", "--references-through", "2"],
            b""
        )
        .stdout,
        with_workloads.stdout
    );
}

#[test]
fn reuse_review_pins_the_effective_assignments_for_each_synthetic_capture() {
    let dir = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-reuse-review-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let source = dir.0.join("SYNTHETIC-CANARY-source");
    let database = dir.0.join("catalog");
    let keys = dir.0.join("keys");
    let copied = dir.0.join("copy");
    for path in [&source, &database, &keys, &copied] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for name in ["a.env", "b.env"] {
        fs::write(source.join(name), b"").unwrap();
    }
    let db = database.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let copy = copied.to_str().unwrap();
    let domain = "domain.synthetic";
    assert!(cli()
        .args(["init-key", keys])
        .output()
        .unwrap()
        .status
        .success());
    let scan = |run| {
        accepted(
            cli()
                .args([
                    "scan",
                    "--summary",
                    "--save",
                    db,
                    keys,
                    domain,
                    run,
                    source.to_str().unwrap(),
                ])
                .output()
                .unwrap(),
        )
    };
    scan("SYNTHETIC-CANARY-earlier");
    let wall_time = || chrono::DateTime::<chrono::Utc>::from(std::time::SystemTime::now());
    let earlier_at = wall_time().to_rfc3339();
    scan("SYNTHETIC-CANARY-later");
    let later_at = wall_time().to_rfc3339();
    let compared = (wall_time() + chrono::Duration::seconds(1)).to_rfc3339();
    let effective = "2000-01-01T00:00:00Z";
    let assign = |entry: &[&str]| {
        accepted(
            cli()
                .args(["assign", db, keys, domain])
                .args(entry)
                .output()
                .unwrap(),
        )
    };
    assign(&[
        "SYNTHETIC-CANARY-earlier",
        "occ.00000",
        "1",
        "0",
        "7",
        "1",
        effective,
    ]);
    assign(&[
        "SYNTHETIC-CANARY-earlier",
        "occ.00001",
        "2",
        "0",
        "7",
        "2",
        effective,
    ]);
    assign(&[
        "SYNTHETIC-CANARY-later",
        "occ.00000",
        "3",
        "0",
        "7",
        "2",
        effective,
    ]);
    assign(&[
        "SYNTHETIC-CANARY-later",
        "occ.00001",
        "4",
        "0",
        "9",
        "1",
        effective,
    ]);
    let earlier = dir.0.join("earlier-input");
    let later = dir.0.join("later-input");
    let two_matches = framed(&[
        (700, 901, 1, "password", SECRET),
        (700, 902, 1, "password", SECRET),
    ]);
    fs::write(&earlier, &two_matches).unwrap();
    fs::write(&later, &two_matches).unwrap();
    let report = cli()
        .args([
            "synthetic-credential-reuse-between",
            &earlier_at,
            earlier.to_str().unwrap(),
            &later_at,
            later.to_str().unwrap(),
            &compared,
            "snapshot",
        ])
        .output()
        .unwrap();
    assert_eq!(accepted(report.clone())["schema_version"], 2);
    accepted(invoke(
        &["put-reuse", db, keys, domain, "comparison"],
        &[],
        &report.stdout,
    ));
    let review = |catalog, flags: &[&str]| {
        cli()
            .args(["reuse-review", catalog, keys, domain, "comparison"])
            .args(flags)
            .output()
            .unwrap()
    };
    let flags = [
        "--bind", "3", "4", "--bind", "0", "1", "--bind", "1", "2", "--bind", "2", "3",
    ];
    let original = review(db, &flags);
    refused(review(db, &["--recorded"]));
    let page = accepted(original.clone());
    assert_eq!(page["through"], 4);
    assert_eq!(page["bindings"][0]["decision"]["run"], 1);
    assert_eq!(page["bindings"][3]["decision"]["run"], 2);
    let analysis = accepted(invoke(&["from-reuse-review"], &[], &original.stdout));
    let relations: Vec<_> = analysis["result"]["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| pair["relationship"].as_str().unwrap())
        .collect();
    assert_eq!(
        relations,
        [
            "different_versions_of_one_asset",
            "same_declared_version",
            "different_declared_assets",
            "different_declared_assets",
        ]
    );

    for bad in [
        vec!["--bind", "0", "1", "--bind", "1", "1"],
        vec!["--bind", "0", "3", "--bind", "3", "4"],
        vec!["--bind", "0", "1", "--bind", "4", "4"],
        vec!["--through", "3", "--bind", "0", "1", "--bind", "3", "4"],
    ] {
        refused(review(db, &bad));
    }
    let within_capture = review(db, &["--bind", "0", "1", "--bind", "1", "2"]);
    assert!(within_capture.status.success());
    assert_eq!(
        accepted(invoke(&["from-reuse-review"], &[], &within_capture.stdout))["result"]["matches"],
        json!([])
    );

    assign(&[
        "SYNTHETIC-CANARY-later",
        "occ.00001",
        "5",
        "4",
        "0",
        "0",
        effective,
    ]);
    refused(review(db, &flags));
    let mut pinned = flags.to_vec();
    pinned.extend_from_slice(&["--through", "4"]);
    assert_eq!(review(db, &pinned).stdout, original.stdout);
    accepted(
        cli()
            .args(["copy", db, keys, domain, copy, keys])
            .output()
            .unwrap(),
    );
    assert_eq!(review(copy, &pinned).stdout, original.stdout);
    let regular = dir.0.join("regular-output");
    let refused_export = cli()
        .args(["reuse-review", db, keys, domain, "comparison"])
        .args(&pinned)
        .stdout(File::create(&regular).unwrap())
        .output()
        .unwrap();
    refused(refused_export);
    assert_eq!(fs::metadata(&regular).unwrap().len(), 0);
}

#[test]
fn compares_two_captures_at_a_separate_evidence_time() {
    let dir = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-reuse-between-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let earlier = dir.0.join("SYNTHETIC-EARLIER-NAME");
    let later = dir.0.join("SYNTHETIC-LATER-NAME");
    let earlier_only = b"SYNTHETIC-EARLIER-CANARY";
    let later_only = b"SYNTHETIC-LATER-CANARY";
    fs::write(
        &earlier,
        framed(&[
            (700, 901, 1, "password", SECRET),
            (700, 902, 1, "password", SECRET),
            (700, 903, 1, "password", earlier_only),
            (700, 904, 1, "password", earlier_only),
            (701, 901, 1, "password", SECRET),
        ]),
    )
    .unwrap();
    let later_frame = framed(&[
        (700, 901, 1, "password", SECRET),
        (700, 902, 1, "password", SECRET),
        (700, 903, 1, "password", later_only),
        (700, 904, 1, "password", later_only),
        (702, 901, 1, "password", SECRET),
        (700, 905, 1, "token", earlier_only),
    ]);
    fs::write(&later, &later_frame).unwrap();
    let observed = "2026-03-02T00:00:00Z";
    let compared = "2026-03-03T00:00:00Z";
    let base = [
        "synthetic-credential-reuse-between",
        AT,
        earlier.to_str().unwrap(),
        observed,
        later.to_str().unwrap(),
        compared,
    ];
    let compare = |query: &[&str]| cli().args(base).args(query).output().unwrap();
    let wire = compare(&["snapshot"]);
    assert!(wire.stdout.len() <= ds_domain::credential_reuse::MAX_SNAPSHOT_BYTES);
    let snapshot = accepted(wire.clone());
    assert_eq!(snapshot["schema_version"], 2);
    assert_eq!(snapshot["observed_at"], compared);
    assert_eq!(
        snapshot["captures"],
        json!({"earlier_observed_at": AT, "later_observed_at": observed, "first_later_slot": 5})
    );
    assert!(!snapshot.to_string().contains("SYNTHETIC"));
    assert_eq!(snapshot["slots"][0]["asset"], 0);
    assert_eq!(snapshot["slots"][5]["asset"], 5);
    let representatives: Vec<_> = snapshot["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|slot| slot["representative"].as_u64().unwrap())
        .collect();
    assert_eq!(representatives, [0, 0, 2, 3, 4, 0, 0, 7, 8, 9, 10]);

    let from = ["from-credential-reuse-snapshot"];
    let query = |args: &[&str]| accepted(invoke(&from, args, &wire.stdout));
    let result = query(&["matches"]);
    assert_eq!(accepted(compare(&["matches"])), result);
    let matches = result["result"]["matches"].as_array().unwrap();
    let ids: Vec<_> = matches
        .iter()
        .map(|edge| edge["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["reuse.05.00", "reuse.05.01", "reuse.06.00", "reuse.06.01"]
    );
    for edge in matches {
        assert_eq!(edge["observed_at"], compared);
        assert!(edge["valid_from"].is_null());
    }
    let lineage = |at| query(&["lineage", "version.05", "--as-of", at]);
    assert_eq!(lineage(observed)["result"]["links"], json!([]));
    assert_eq!(
        lineage(compared)["result"]["links"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let catalog = query(&["catalog"]);
    let runs = catalog["result"]["runs"].as_array().unwrap();
    let times = ["comparison", "earlier", "later"].map(|side| {
        let id = format!("run.00.{side}");
        &runs.iter().find(|run| run["id"] == id).unwrap()["started_at"]
    });
    assert_eq!(times, [&json!(compared), &json!(AT), &json!(observed)]);

    let catalog_dir = dir.0.join("catalog");
    let key_dir = dir.0.join("keys");
    for path in [&catalog_dir, &key_dir] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    assert!(cli()
        .arg("init-key")
        .arg(&key_dir)
        .output()
        .unwrap()
        .status
        .success());
    let selection = [
        catalog_dir.to_str().unwrap(),
        key_dir.to_str().unwrap(),
        "domain.synthetic",
        "capture-comparison",
    ];
    assert_eq!(
        accepted(invoke(&["put-reuse"], &selection, &wire.stdout)),
        json!({"stored":true})
    );
    let stored = cli().arg("get-reuse").args(selection).output().unwrap();
    assert_eq!(accepted(stored.clone()), snapshot);
    assert_eq!(
        accepted(invoke(&from, &["matches"], &stored.stdout)),
        result
    );
    assert_eq!(
        accepted(
            cli()
                .arg("list-reuse")
                .args(&selection[..3])
                .output()
                .unwrap()
        )["runs"][0]["matched_pairs"],
        4
    );

    let malformed = [
        ("/schema_version", json!(1)),
        ("/captures", Value::Null),
        ("/captures", json!([AT, observed, 5])),
        ("/captures/first_later_slot", json!(0)),
        ("/captures/first_later_slot", json!(11)),
        ("/captures/earlier_observed_at", json!(observed)),
        (
            "/captures/later_observed_at",
            json!("2026-03-03T00:00:00-01:00"),
        ),
        ("/slots/3/representative", json!(2)),
        ("/slots/8/representative", json!(7)),
        ("/slots/5/asset", json!(0)),
    ];
    for (field, invalid) in malformed {
        let mut candidate = snapshot.clone();
        *candidate.pointer_mut(field).unwrap() = invalid;
        refused(invoke(
            &from,
            &["matches"],
            &serde_json::to_vec(&candidate).unwrap(),
        ));
    }
    for (index, invalid) in [(1, observed), (4, base[2]), (5, AT)] {
        let mut args = base;
        args[index] = invalid;
        refused(cli().args(args).arg("snapshot").output().unwrap());
    }
    let alias = dir.0.join("alias");
    symlink(&later, &alias).unwrap();
    let mut args = base;
    args[4] = alias.to_str().unwrap();
    refused(cli().args(args).arg("snapshot").output().unwrap());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&later, &alias).unwrap();
    refused(compare(&["snapshot"]));
    fs::remove_file(alias).unwrap();

    let dense = |count| {
        let bytes = [b'z'; 512];
        framed(
            &(1..=count)
                .map(|asset| (1, asset, 1, "token", bytes.as_slice()))
                .collect::<Vec<_>>(),
        )
    };
    fs::write(&earlier, dense(32)).unwrap();
    fs::write(&later, dense(32)).unwrap();
    let full = compare(&["snapshot"]);
    assert!(full.stdout.len() <= ds_domain::credential_reuse::MAX_SNAPSHOT_BYTES);
    assert_eq!(
        accepted(full.clone())["slots"].as_array().unwrap().len(),
        64
    );
    let summary = ds_domain::credential_reuse::ReuseSnapshot::decode(&full.stdout)
        .unwrap()
        .encode()
        .unwrap();
    let run = ds_domain::RunId::parse("dense").unwrap();
    let summary =
        ds_domain::credential_reuse::ReuseSnapshot::stored_summary(&run, &summary).unwrap();
    assert_eq!(summary.matched_pairs, 1024);
    assert_eq!(
        accepted(invoke(&from, &["overview"], &full.stdout))["result"]["relationships"]
            ["confirmed"],
        1024
    );
    fs::write(&later, dense(33)).unwrap();
    refused(compare(&["snapshot"]));
    fs::write(&later, &later_frame[..later_frame.len() - 1]).unwrap();
    refused(compare(&["snapshot"]));
}

#[test]
fn saves_and_reopens_only_reuse_metadata_in_the_encrypted_catalog() {
    let dir = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-reuse-store-{}", std::process::id())),
    );
    let catalog = dir.0.join("catalog");
    let keys = dir.0.join("keys");
    let backup = dir.0.join("backup");
    let backup_keys = dir.0.join("backup-keys");
    for path in [&dir.0, &catalog, &keys, &backup, &backup_keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for path in [&keys, &backup_keys] {
        let initialized = cli().arg("init-key").arg(path).output().unwrap();
        assert!(initialized.status.success() && initialized.stdout.is_empty());
    }

    let raw = framed(&[
        (1, 10001, 1, "password", SECRET),
        (1, 10002, 1, "password", SECRET),
    ]);
    let captured = pipe(&["snapshot"], &raw);
    let report = accepted(captured.clone());
    let paths = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let run = "batch-01";
    let put = ["put-reuse", paths[0], paths[1], paths[2], run];
    refused(invoke(&put, &[], &raw));
    refused(invoke(
        &["put-reuse", paths[0], paths[1], "domain.foreign", run],
        &[],
        &captured.stdout,
    ));
    refused(invoke(
        &["put-reuse", paths[0], paths[1], paths[2], "../batch"],
        &[],
        &captured.stdout,
    ));
    assert!(fs::read_dir(&catalog).unwrap().next().is_none());

    for _ in 0..2 {
        assert_eq!(
            accepted(invoke(&put, &[], &captured.stdout)),
            json!({"stored":true})
        );
    }
    let mut conflicting = report.clone();
    conflicting["observed_at"] = json!("2026-03-02T00:00:00Z");
    refused(invoke(
        &put,
        &[],
        &serde_json::to_vec(&conflicting).unwrap(),
    ));

    let get = ["get-reuse", paths[0], paths[1], paths[2], run];
    let saved = cli().args(get).output().unwrap();
    assert_eq!(accepted(saved.clone()), report);
    assert_eq!(
        accepted(invoke(
            &["from-credential-reuse-snapshot"],
            &["matches"],
            &saved.stdout
        )),
        accepted(pipe(&["matches"], &raw))
    );
    assert_eq!(
        accepted(cli().arg("list-reuse").args(paths).output().unwrap()),
        json!({
            "schema_version":1,"runs":[{"run":run,"observed_at":AT,"snapshot_version":1,"specimens":2,"matched_pairs":1}],"next_after":null
        })
    );
    assert_eq!(
        accepted(
            cli()
                .arg("list-reuse")
                .args(paths)
                .arg(run)
                .output()
                .unwrap()
        )["runs"],
        json!([])
    );
    assert_eq!(
        accepted(cli().arg("history").args(paths).output().unwrap())["runs"],
        json!([])
    );
    assert_eq!(
        accepted(cli().arg("verify").args(paths).output().unwrap()),
        json!({"schema_version":1,"verified":true})
    );

    let bytes = fs::read(catalog.join("catalog.sqlite")).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3\0"));
    let copied = cli()
        .arg("copy")
        .args(paths)
        .arg(&backup)
        .arg(&backup_keys)
        .output()
        .unwrap();
    assert!(copied.status.success(), "{copied:?}");
    let copied_report = cli()
        .arg("get-reuse")
        .arg(backup)
        .arg(backup_keys)
        .args([paths[2], run])
        .output()
        .unwrap();
    assert_eq!(accepted(copied_report), report);
}

#[test]
fn requires_an_anonymous_pipe_or_one_pinned_regular_local_file() {
    let dir = FixtureDir(
        Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!("ds-reuse-{}", std::process::id())),
    );
    fs::DirBuilder::new().mode(0o700).create(&dir.0).unwrap();
    let path = dir.0.join("synthetic-CANARY-frame");
    let fixture = framed(&[(1, 1, 1, "token", SECRET), (1, 2, 1, "token", SECRET)]);
    fs::write(&path, &fixture).unwrap();

    let inspect = |path: &Path| {
        cli()
            .args(["synthetic-credential-reuse-file", AT])
            .arg(path)
            .arg("matches")
            .output()
            .unwrap()
    };
    assert_eq!(
        accepted(inspect(&path)),
        accepted(pipe(&["matches"], &fixture))
    );
    refused(
        cli()
            .args(["synthetic-credential-reuse", AT, "matches"])
            .stdin(File::open(&path).unwrap())
            .output()
            .unwrap(),
    );
    let link = dir.0.join("symlink");
    symlink(&path, &link).unwrap();
    refused(inspect(&link));
    let hard = dir.0.join("hardlink");
    fs::hard_link(&path, &hard).unwrap();
    refused(inspect(&path));
    let large = dir.0.join("oversized");
    File::create(&large)
        .unwrap()
        .set_len((ds_discovery::credential_reuse::MAX_INPUT + 1) as u64)
        .unwrap();
    refused(inspect(&large));
}
