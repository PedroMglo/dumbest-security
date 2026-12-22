use super::{cli, Fixture};
use ds_domain::formats::lineage::{systemd_comparison::Comparison, FormatLineage};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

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
}

fn service_files(root: &Path, later: bool) -> [PathBuf; 5] {
    fs::DirBuilder::new().mode(0o700).create(root).unwrap();
    let [service, other, environment, direct, named] = [
        "00-unit-canary",
        "10-unit-canary",
        "20-environment-canary",
        "30-direct-canary",
        "40-named-canary",
    ]
    .map(|name| root.join(name));
    let optional = if later { "-" } else { "" };
    let credential_source = if later {
        direct.file_name().unwrap().to_str().unwrap()
    } else {
        direct.to_str().unwrap()
    };
    let named_load = if later {
        ""
    } else {
        "LoadCredential=fixture-canary:40-named-canary\n"
    };
    fs::write(
        &service,
        format!(
            "[Service]\nEnvironmentFile={optional}{}\nLoadCredential=direct-canary:{credential_source}\n{named_load}",
            environment.display(),
        ),
    )
    .unwrap();
    fs::write(
        &other,
        format!(
            "[Service]\nLoadCredential=direct-canary:{}\n",
            direct.display()
        ),
    )
    .unwrap();
    fs::write(&environment, b"DB_PASSWORD=synthetic-environment-canary\n").unwrap();
    fs::write(&direct, b"synthetic-file-canary\n").unwrap();
    fs::write(&named, b"synthetic-named-value-canary\n").unwrap();
    if later {
        fs::write(root.join("05-canary"), b"unrelated-canary\n").unwrap();
    }
    [service, other, environment, direct, named]
}

#[test]
fn systemd_references_replay_unit_and_target_versions_across_recorded_captures() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    let scope = [
        catalog.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    ];
    let early = fixture.0.join("early");
    let late = fixture.0.join("late");
    let before_files = service_files(&early, false);
    let after_files = service_files(&late, true);
    for (run, root) in [("early", &early), ("late", &late)] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[run, root.to_str().unwrap()],
        ]
        .concat()));
    }
    let observe = |run, at, paths: &[PathBuf; 5], selection: &[(usize, &str)], named| {
        let mut args = [
            &["observe-occurrence-systemd-lineage"][..],
            &scope,
            &[run, at],
        ]
        .concat();
        if named {
            args.push("--match-credential-ids");
        }
        args.push("--");
        for (position, &(file, occurrence)) in selection.iter().enumerate() {
            if position == 2 {
                args.push("--");
            }
            args.extend([occurrence, paths[file].to_str().unwrap()]);
        }
        cli(&args)
    };
    let first = "2099-06-01T00:00:00Z";
    let second = "2099-06-02T00:00:00Z";
    let earlier_selection = [
        (0, "occ.00000"),
        (1, "occ.00001"),
        (2, "occ.00002"),
        (3, "occ.00003"),
        (4, "occ.00004"),
    ];
    let later_selection = [
        (1, "occ.00002"),
        (0, "occ.00000"),
        (3, "occ.00004"),
        (4, "occ.00005"),
        (2, "occ.00003"),
    ];
    let before = accepted(observe(
        "early",
        first,
        &before_files,
        &earlier_selection,
        true,
    ));
    let after = accepted(observe(
        "late",
        second,
        &after_files,
        &later_selection,
        true,
    ));
    let explicit_only = accepted(observe(
        "early",
        first,
        &before_files,
        &earlier_selection,
        false,
    ));
    let explicit_only = FormatLineage::decode(&explicit_only).unwrap();
    assert!(explicit_only.systemd_names().is_none());
    assert_eq!(explicit_only.reference_count(), 3);

    for (name, snapshot, ordinals) in [
        ("before", &before, [0, 1, 2, 3, 4]),
        ("after", &after, [2, 0, 4, 5, 3]),
    ] {
        let report = FormatLineage::decode_stored(snapshot.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(report.recorded_sources().unwrap().ordinals, ordinals);
        assert!(report.environment_files().is_some() && report.systemd_names().is_some());
        let base = accepted(replay(&["from-format-lineage", "snapshot"], snapshot));
        accepted(replay(
            &[&["put-format"][..], &scope, &[name]].concat(),
            &base,
        ));
        accepted(replay(
            &[&["put-format-lineage"][..], &scope, &[name]].concat(),
            snapshot,
        ));
        let exported = accepted(cli(&[
            &["export-format-lineage-source"][..],
            &scope,
            &[name, "101"],
        ]
        .concat()));
        assert!(ds_domain::formats::lineage::transfer::Source::decode(&exported).is_some());
    }
    fs::rename(&before_files[3], early.join("retired-canary")).unwrap();
    fs::write(&before_files[3], b"synthetic-file-canary\n").unwrap();
    refused(observe(
        "early",
        first,
        &before_files,
        &earlier_selection,
        true,
    ));
    fs::rename(early, fixture.0.join("earlier-moved")).unwrap();
    fs::rename(late, fixture.0.join("later-moved")).unwrap();
    let read = |name| accepted(cli(&[&["get-format-lineage"][..], &scope, &[name]].concat()));
    let alignment = br#"{"services":[{"earlier":0,"later":1},{"earlier":1,"later":0}],"targets":[{"earlier":2,"later":4},{"earlier":3,"later":2},{"earlier":4,"later":3}]}"#;
    let snapshot = accepted(replay(
        &["compare-systemd-lineages", "snapshot"],
        &[&read("before")[..], &read("after"), alignment].concat(),
    ));
    let comparison = Comparison::decode(&snapshot).unwrap();
    let report = serde_json::to_value(comparison.report().unwrap()).unwrap();
    assert_eq!(
        report["earlier"]["recorded_sources"]["capture"]["sequence"],
        1
    );
    assert_eq!(
        report["later"]["recorded_sources"]["capture"]["sequence"],
        2
    );
    let references = report["references"].as_array().unwrap();
    assert!(references.iter().any(|row| row["usage_changed"] == true
        && row["earlier"]["environment_file"] == "required"
        && row["later"]["environment_file"] == "optional"
        && row["earlier"]["unit_ordinal"] == 0
        && row["earlier"]["target_ordinal"] == 2
        && row["later"]["target_ordinal"] == 3));
    assert!(references.iter().any(|row| row["usage_changed"] == true
        && row["later"]["matched_by_name"] == true
        && row["earlier"]["target_ordinal"] == 3));
    assert!(references.iter().any(
        |row| row["status"] == "recorded_earlier_only" && row["earlier"]["target_ordinal"] == 4
    ));

    let mut modified: Value = serde_json::from_slice(&snapshot).unwrap();
    modified["later"]["recorded_sources"]["capture"]["sequence"] = json!(1);
    assert!(Comparison::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
    modified["later"]
        .as_object_mut()
        .unwrap()
        .remove("recorded_sources");
    modified["later"]["schema_version"] = json!(4);
    assert!(Comparison::decode(&serde_json::to_vec(&modified).unwrap()).is_none());
    verify_recorded_workloads(&scope, first, second);
}

fn verify_recorded_workloads(scope: &[&str], declared_at: &str, observed_at: &str) {
    let ns = ds_domain::graph::timestamp(declared_at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":8,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":10,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":9,"occurrence":2,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":7,"occurrence":3,"observed_ns":ns,"valid_from_ns":ns},
        {"workload":11,"occurrence":5,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = accepted(replay(
        &[&["lineage-snapshot"][..], scope, &["late"]].concat(),
        &declarations,
    ));
    accepted(replay(
        &[&["put-lineage"][..], scope, &["late"]].concat(),
        &lineage,
    ));
    let review = |effective_at, through| {
        accepted(replay(
            &[
                &["review-systemd-workloads"][..],
                scope,
                &["after", "--snapshot"],
            ]
            .concat(),
            &serde_json::to_vec(&json!({
                "schema_version": 1,
                "effective_at": effective_at,
                "references_through": through
            }))
            .unwrap(),
        ))
    };
    let snapshot = review(observed_at, 1);
    let report: Value = serde_json::from_slice(&accepted(replay(
        &["from-systemd-workload-review", "report"],
        &snapshot,
    )))
    .unwrap();
    let result = &report["result"];
    assert_eq!(result["capture"]["sequence"], 2);
    assert_eq!(result["reference_coverage"]["receipt"], 1);
    let files = result["files"].as_array().unwrap();
    assert_eq!(
        files
            .iter()
            .map(|file| file["ordinal"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [2, 0, 4, 3]
    );
    assert_eq!(
        files[3]["settings"],
        json!([{"role":"optional-environment-file","unit_sample":1,"unit_ordinal":0}])
    );
    assert!(files[2]["settings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|role| { role["role"] == "credential-name-candidate" && role["unit_ordinal"] == 0 }));
    let reached = |bytes: &[u8]| {
        let impact: Value = serde_json::from_slice(&accepted(replay(
            &["from-systemd-workload-review", "impact", "sample.04"],
            bytes,
        )))
        .unwrap();
        impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let active = reached(&snapshot);
    for expected in ["sample.01", "workload.consumer.7", "workload.consumer.8"] {
        assert!(active.iter().any(|id| id == expected), "{active:?}");
    }
    for unrelated in [
        "workload.consumer.9",
        "workload.consumer.10",
        "workload.consumer.11",
    ] {
        assert!(!active.iter().any(|id| id == unrelated), "{active:?}");
    }
    let before = reached(&review(declared_at, 1));
    assert!(before.iter().any(|id| id == "workload.consumer.7"));
    assert!(!before.iter().any(|id| id == "workload.consumer.8"));
    let unbound = reached(&review(observed_at, 0));
    assert!(unbound.iter().any(|id| id == "sample.01"));
    assert!(!unbound
        .iter()
        .any(|id| id.starts_with("workload.consumer.")));
}
