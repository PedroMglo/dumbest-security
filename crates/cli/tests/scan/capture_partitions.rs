use super::{cli, fs, query, Command, Fixture};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    io::{self, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        process::CommandExt,
    },
    process::{Output, Stdio},
    time::Duration,
};

#[test]
fn refined_plan_coalesces_probed_siblings_within_the_capture_budget() {
    let fixture = Fixture::new();
    let catalog = fixture.0.join("catalog");
    let keys_path = fixture.keys();
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    for path in ["a/one", "a/two", "a/three", "b/one", "b/two"] {
        let directory = source.join(path);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("fixture.crt"), b"synthetic fixture").unwrap();
    }
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let base = [
        "scan-partitions",
        "--split-depth",
        "2",
        "--page-size",
        "8",
        "--refine-entry-limits",
        "--partition-max-entries",
        "4",
    ];
    let ordinary = cli(&[&base[..], &["--", root]].concat());
    assert!(ordinary.status.success(), "{ordinary:?}");
    let ordinary: Value = serde_json::from_slice(&ordinary.stdout).unwrap();
    assert_eq!(ordinary["page"]["total_partitions"], 5);
    let grouped = cli(&[&base[..], &["--coalesce-small-directories", "--", root]].concat());
    assert!(grouped.status.success(), "{grouped:?}");
    let plan: Value = serde_json::from_slice(&grouped.stdout).unwrap();
    assert_eq!(plan["schema_version"], 5);
    assert_eq!(plan["page"]["total_partitions"], 3);
    let entries = plan["partitions"].as_array().unwrap();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry["targets_hex"].as_array().unwrap().len())
            .collect::<Vec<_>>(),
        [2, 1, 2]
    );
    assert!(entries.iter().all(|entry| entry["recursive"] == true));

    let mut legacy = plan.clone();
    legacy["schema_version"] = json!(4);
    let rejected_entry = cli(&[
        "scan-partitions",
        "--partition-json",
        &entries[0].to_string(),
    ]);
    assert_eq!(rejected_entry.status.code(), Some(1));
    let args = [
        "capture-partitions",
        db,
        keys,
        "domain.local",
        "coalesced",
        "--plan-stream",
        "--metadata-only",
    ];
    let rejected = pipe(&args, &serde_json::to_vec(&legacy).unwrap());
    assert_eq!(rejected.status.code(), Some(1), "{rejected:?}");
    let captured = pipe(&args, &grouped.stdout);
    assert!(captured.status.success(), "{captured:?}");
    let review = pipe(
        &[&args[..], &["--review", "--metadata-details"]].concat(),
        &grouped.stdout,
    );
    assert!(review.status.success(), "{review:?}");
    let text = std::str::from_utf8(&review.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
    let report: Value = serde_json::from_str(text).unwrap();
    assert_eq!(report["saved_partitions"], 3);
    assert_eq!(report["saved_candidates"], 5);
    assert_eq!(report["filename_profiles"], json!({"certificate":5}));
}

#[test]
fn location_coverage_compares_refined_scopes_and_deduplicates_overlapping_captures() {
    let fixture = Fixture::new();
    let catalog = fixture.0.join("catalog");
    let keys = fixture.keys();
    let source = fixture.0.join("source-CANARY");
    let child = source.join("child-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    fs::create_dir_all(&child).unwrap();
    fs::write(child.join("shared-CANARY.crt"), b"synthetic fixture").unwrap();
    fs::write(source.join("earlier-CANARY"), b"synthetic fixture").unwrap();
    let [db, keys, root, nested] =
        [&catalog, &keys, &source, &child].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let scan = |run, scope| {
        cli(&[
            "scan",
            "--summary",
            "--save",
            db,
            keys,
            domain,
            run,
            "--",
            scope,
        ])
    };
    assert!(scan("earlier-parent", root).status.success());

    fs::rename(
        source.join("earlier-CANARY"),
        fixture.0.join("moved-earlier-CANARY"),
    )
    .unwrap();
    fs::write(source.join("later-CANARY"), b"synthetic fixture").unwrap();
    std::os::unix::fs::symlink("later-CANARY", source.join("link-CANARY")).unwrap();
    assert!(scan("later-child", nested).status.success());
    assert_eq!(scan("later-parent", root).status.code(), Some(2));
    assert!(cli(&[
        "scan",
        "--summary",
        "--profile-registry",
        "4",
        "--save",
        db,
        keys,
        domain,
        "different-registry",
        "--",
        nested,
    ])
    .status
    .success());

    let args = [
        "diff-location-coverage",
        db,
        keys,
        domain,
        "earlier-parent",
        "--",
    ];
    let compare = |runs: &[&str]| cli(&[&args[..], runs].concat());
    let report = compare(&["later-child", "later-parent"]);
    assert!(report.status.success(), "{report:?}");
    let text = std::str::from_utf8(&report.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("location_tag"));
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        parsed["comparison"],
        json!({
            "earlier_complete":true,
            "earlier_locations":2,
            "later_captures":2,
            "partial_later_captures":1,
            "later_observations":3,
            "later_distinct_locations":2,
            "shared_locations":1,
            "only_observed_earlier":1,
            "only_observed_later":1,
            "absence_is_not_proof":true
        })
    );
    assert_eq!(
        compare(&["later-parent", "later-child"]).stdout,
        report.stdout
    );
    for rejected in [
        &[][..],
        &["later-child", "later-child"],
        &["earlier-parent"],
        &["different-registry"],
        &["missing"],
    ] {
        let output = compare(rejected);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
    }

    fs::write(child.join("third-CANARY"), b"synthetic fixture").unwrap();
    assert!(scan("third-child", nested).status.success());
    let compare_cohorts =
        |runs: &[&str]| cli(&[&["diff-location-cohorts", db, keys, domain], runs].concat());
    let report = compare_cohorts(&[
        "earlier-parent",
        "later-child",
        "--",
        "later-parent",
        "third-child",
    ]);
    assert!(report.status.success(), "{report:?}");
    let text = std::str::from_utf8(&report.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("location_tag"));
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        parsed["comparison"],
        json!({
            "earlier":{"captures":2,"partial_captures":0,"observations":3,"distinct_locations":2},
            "later":{"captures":2,"partial_captures":1,"observations":4,"distinct_locations":3},
            "shared_locations":1,
            "only_observed_earlier":1,
            "only_observed_later":2,
            "absence_is_not_proof":true
        })
    );
    assert_eq!(
        compare_cohorts(&[
            "later-child",
            "earlier-parent",
            "--",
            "third-child",
            "later-parent",
        ])
        .stdout,
        report.stdout
    );
    for rejected in [
        &["--", "later-parent"][..],
        &["earlier-parent", "--"],
        &["earlier-parent", "later-parent"],
        &["earlier-parent", "earlier-parent", "--", "later-parent"],
        &["earlier-parent", "--", "later-parent", "later-parent"],
        &[
            "earlier-parent",
            "later-parent",
            "--",
            "later-child",
            "third-child",
        ],
        &["earlier-parent", "--", "earlier-parent"],
        &["earlier-parent", "--", "different-registry"],
        &["earlier-parent", "--", "missing"],
    ] {
        let output = compare_cohorts(rejected);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn compares_authenticated_metadata_plans_without_accessing_their_sources() {
    let fixture = Fixture::new();
    let catalog = fixture.0.join("catalog");
    let keys_path = fixture.keys();
    let source = fixture.0.join("source-CANARY");
    let nested = source.join("a");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    fs::create_dir_all(&nested).unwrap();
    fs::create_dir(source.join("b")).unwrap();
    fs::write(nested.join("shared-CANARY"), b"synthetic fixture").unwrap();
    fs::write(source.join("b/earlier-CANARY"), b"synthetic fixture").unwrap();
    let [db, keys, root, child] =
        [&catalog, &keys_path, &source, &nested].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let plan = |root| cli(&["scan-partitions", "--page-size", "1", "--", root]);
    let capture = |prefix, plan: &[u8], options: &[&str]| {
        let args = [
            "capture-partitions",
            db,
            keys,
            domain,
            prefix,
            "--plan-stream",
            "--metadata-only",
        ];
        pipe(&[args.as_slice(), options].concat(), plan)
    };
    let earlier_root = plan(root);
    let earlier_child = plan(child);
    let legacy = ["--profile-registry", "5"];
    assert!(earlier_root.status.success() && earlier_child.status.success());
    assert!(capture("earlier-root", &earlier_root.stdout, &legacy)
        .status
        .success());
    assert!(capture("earlier-child", &earlier_child.stdout, &legacy)
        .status
        .success());
    for prefix in ["missing", "conflict"] {
        let partial = capture(
            prefix,
            &earlier_root.stdout,
            &[legacy.as_slice(), &["--until-page", "1"]].concat(),
        );
        assert_eq!(partial.status.code(), Some(2), "{partial:?}");
    }
    let wrong_scope = cli(&[
        "scan",
        "--summary",
        "--save",
        db,
        keys,
        domain,
        "conflict-scan-00002",
        "--",
        child,
    ]);
    assert!(wrong_scope.status.success(), "{wrong_scope:?}");

    fs::remove_file(source.join("b/earlier-CANARY")).unwrap();
    fs::write(source.join("b/later-CANARY"), b"synthetic fixture").unwrap();
    fs::write(nested.join("fresh-CANARY"), b"synthetic fixture").unwrap();
    std::os::unix::fs::symlink("a", source.join("link-CANARY")).unwrap();
    let later_root = plan(root);
    let later_child = plan(child);
    assert_eq!(later_root.status.code(), Some(2), "{later_root:?}");
    assert!(later_child.status.success());
    let partial = capture("later-root", &later_root.stdout, &legacy);
    assert_eq!(partial.status.code(), Some(2), "{partial:?}");
    assert!(capture("later-child", &later_child.stdout, &legacy)
        .status
        .success());
    assert!(capture("current-child", &later_child.stdout, &[])
        .status
        .success());
    fs::rename(&source, fixture.0.join("moved-CANARY")).unwrap();

    let framed = |plans: &[&[u8]]| plans.join(b"\n--\n".as_slice());
    let base = [
        "compare-partition-captures",
        db,
        keys,
        domain,
        "--plan-stream",
    ];
    let prefixes = [
        "earlier-root",
        "earlier-child",
        "--",
        "later-root",
        "later-child",
    ];
    let compare = |options: &[&str], prefixes: &[&str], input: &[u8]| {
        pipe(&[base.as_slice(), options, prefixes].concat(), input)
    };
    let input = framed(&[
        &earlier_root.stdout,
        &earlier_child.stdout,
        &later_root.stdout,
        &later_child.stdout,
    ]);
    let report = compare(&[], &prefixes, &input);
    assert_eq!(report.status.code(), Some(2), "{report:?}");
    assert_eq!(compare(&legacy, &prefixes, &input).stdout, report.stdout);
    let text = std::str::from_utf8(&report.stdout).unwrap();
    assert!(
        !text.contains("CANARY") && !text.contains("targets_hex") && !text.contains("earlier-root")
    );
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["earlier_plans"], 2);
    assert_eq!(parsed["later_plans"], 2);
    assert_eq!(parsed["earlier_incomplete_listings"], 0);
    assert_eq!(parsed["later_incomplete_listings"], 1);
    assert_eq!(
        parsed["comparison"],
        json!({
            "earlier":{"captures":3,"partial_captures":0,"observations":3,"distinct_locations":2},
            "later":{"captures":3,"partial_captures":0,"observations":5,"distinct_locations":3},
            "shared_locations":1,
            "only_observed_earlier":1,
            "only_observed_later":2,
            "absence_is_not_proof":true
        })
    );
    let cutoff = parsed["scans_through"].as_u64().unwrap().to_string();
    assert_eq!(
        compare(&["--scans-through", &cutoff], &prefixes, &input).stdout,
        report.stdout
    );
    let incomplete = framed(&[&earlier_root.stdout, &later_root.stdout]);
    let swapped = framed(&[
        &earlier_child.stdout,
        &earlier_root.stdout,
        &later_root.stdout,
        &later_child.stdout,
    ]);
    for rejected in [
        compare(&[], &prefixes, &swapped),
        compare(&[], &prefixes, &incomplete),
        compare(&[], &prefixes, &framed(&[&input, &earlier_root.stdout])),
        compare(&["--scans-through", "0"], &prefixes, &input),
        compare(&["--profile-registry", "4"], &prefixes, &input),
        compare(
            &[],
            &["earlier-child", "--", "current-child"],
            &framed(&[&earlier_child.stdout, &later_child.stdout]),
        ),
        compare(&[], &["missing", "--", "later-root"], &incomplete),
        compare(&[], &["conflict", "--", "later-root"], &incomplete),
        compare(&[], &["earlier-root", "--", "earlier-root"], &incomplete),
        compare(
            &[],
            &["later-root", "--", "earlier-root"],
            &framed(&[&later_root.stdout, &earlier_root.stdout]),
        ),
    ] {
        assert_eq!(rejected.status.code(), Some(1), "{rejected:?}");
        assert!(rejected.stdout.is_empty(), "{rejected:?}");
    }
    let regular_path = fixture.0.join("regular-plan-input");
    fs::write(&regular_path, input).unwrap();
    let regular = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(base)
        .args(prefixes)
        .stdin(Stdio::from(fs::File::open(regular_path).unwrap()))
        .output()
        .unwrap();
    assert_eq!(regular.status.code(), Some(1), "{regular:?}");
    assert!(regular.stdout.is_empty());
}

#[test]
fn metadata_capture_names_a_signalled_worker_without_exposing_sources() {
    use std::os::unix::process::CommandExt;

    let fixture = Fixture::new();
    let catalog = fixture.0.join("catalog");
    let keys = fixture.keys();
    let source = fixture.0.join("source-CANARY");
    let first = source.join("a");
    let second = source.join("b");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    fs::create_dir_all(&first).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(first.join("example"), b"synthetic content").unwrap();
    for index in 0..1024 {
        fs::write(second.join(format!("file-{index:04}-CANARY")), b"").unwrap();
    }
    let [db, keys, root] = [&catalog, &keys, &source].map(|path| path.to_str().unwrap());
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let args = [
        "capture-partitions",
        db,
        keys,
        "domain.local",
        "worker-limit",
        "--plan-stream",
        "--metadata-only",
    ];
    let first = pipe(&[&args[..], &["--until-page", "1"]].concat(), &plan.stdout);
    assert_eq!(first.status.code(), Some(2), "{first:?}");
    let size = fs::metadata(catalog.join("catalog.sqlite")).unwrap().len();
    let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    command
        .args(args)
        .args(["--from-page", "2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: change only the child process limits and signal disposition.
    unsafe {
        command.pre_exec(move || {
            let limit = libc::rlimit {
                rlim_cur: size,
                rlim_max: size,
            };
            if libc::signal(libc::SIGXFSZ, libc::SIG_DFL) == libc::SIG_ERR
                || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&plan.stdout).unwrap();
    let refused = child.wait_with_output().unwrap();
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    let output = std::str::from_utf8(&refused.stdout).unwrap();
    assert!(!output.contains("CANARY") && !output.contains("targets_hex"));
    let receipt: Value = serde_json::from_str(output).unwrap();
    assert_eq!(receipt["status"], "capture_refused");
    assert_eq!(receipt["saved_partitions"], 0);
    assert_eq!(receipt["pages"][0]["refused_partition"], 2);
    assert_eq!(
        receipt["pages"][0]["capture_failure"],
        json!({"kind":"signal","signal":libc::SIGXFSZ})
    );
}

#[test]
fn excluded_children_stay_out_of_refined_plans_and_catalog_captures() {
    let fixture = Fixture::new();
    let root = fixture.0.join("source");
    let state = root.join("state");
    let catalog = state.join("catalog");
    let keys = state.join("keys");
    let nested = root.join("kept/state");
    fs::create_dir_all(&nested).unwrap();
    for path in [&state, &catalog, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [root, db, keys] = [&root, &catalog, &keys].map(|path| path.to_str().unwrap());
    assert!(cli(&["init-key", keys]).status.success());
    fs::write(nested.join("retained.crt"), b"synthetic fixture").unwrap();

    let plan = |mode: &[&str]| {
        let mut args = vec!["scan-partitions", "--split-depth", "2"];
        args.extend_from_slice(mode);
        args.extend_from_slice(&["--exclude-child", "state", "--", root]);
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        output.stdout
    };
    let nested_hex = ds_domain::path_hex(nested.as_os_str().as_encoded_bytes());
    for mode in [
        &[][..],
        &["--page-size", "2"],
        &["--page-size", "2", "--refine-entry-limits"],
    ] {
        let bytes = plan(mode);
        let page: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(page["skipped"], json!({"operator_excluded":1}));
        assert_eq!(page["complete_directory_listing"], false);
        assert_eq!(page["partitions"].as_array().unwrap().len(), 1);
        assert_eq!(page["partitions"][0]["targets_hex"], json!([nested_hex]));
    }
    let summary: Value = serde_json::from_slice(&plan(&["--summary"])).unwrap();
    assert_eq!(
        summary["listing"]["skipped"],
        json!({"operator_excluded":1})
    );
    assert_eq!(summary["totals"]["candidate_paths"], 1);

    let mut args = vec![
        "capture-partitions",
        db,
        keys,
        "domain.local",
        "excluded-state",
        "--plan-stream",
        "--metadata-only",
    ];
    let refined = plan(&["--page-size", "2", "--refine-entry-limits"]);
    let captured = pipe(&args, &refined);
    assert_eq!(captured.status.code(), Some(2), "{captured:?}");
    args.extend(["--review", "--metadata-details"]);
    let reviewed = pipe(&args, &refined);
    assert_eq!(reviewed.status.code(), Some(2), "{reviewed:?}");
    let report: Value = serde_json::from_slice(&reviewed.stdout).unwrap();
    assert_eq!(report["saved_partitions"], 1);
    assert_eq!(report["listing_skips"], json!({"operator_excluded":1}));
    assert_eq!(report["filename_profiles"], json!({"certificate":1}));

    for invalid in ["./state", "state/catalog", ".."] {
        let refused = cli(&["scan-partitions", "--exclude-child", invalid, "--", root]);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
}

#[test]
fn refined_pages_feed_disjoint_metadata_captures_with_the_planned_budget() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    let outer = source.join("outer");
    let modest = outer.join("modest");
    let deep = outer.join("deep");
    let leaf = deep.join("leaf");
    let light = source.join("light");
    for path in [&modest, &leaf, &light] {
        fs::create_dir_all(path).unwrap();
    }
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    let dirs = [&source, &outer, &modest, &deep, &leaf];
    let wanted: BTreeSet<_> = dirs
        .into_iter()
        .flat_map(|dir| [dir.join("a"), dir.join("b")])
        .chain(std::iter::once(light.join("a")))
        .chain(["c", "d", "e"].map(|name| source.join(name)))
        .collect();
    for file in &wanted {
        fs::write(file, b"synthetic CANARY").unwrap();
    }
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = |page_size, listing_budget| {
        cli(&[
            "scan-partitions",
            "--refine-entry-limits",
            "--page-size",
            page_size,
            "--partition-max-entries",
            "4",
            "--max-entries",
            listing_budget,
            "--",
            root,
        ])
    };
    let output = plan("2", "40");
    assert!(output.status.success(), "{output:?}");
    let pages: Vec<Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(pages.len(), 4);
    let partitions: Vec<_> = pages
        .iter()
        .flat_map(|page| page["partitions"].as_array().unwrap())
        .collect();
    assert_eq!(partitions.len(), 7);
    let hex = |path: &std::path::Path| ds_domain::path_hex(path.as_os_str().as_encoded_bytes());
    let recursive: BTreeSet<_> = partitions
        .iter()
        .filter(|part| part["recursive"] == true)
        .map(|part| part["targets_hex"][0].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        recursive,
        BTreeSet::from([hex(&modest), hex(&leaf), hex(&light)])
    );
    let exact: BTreeSet<_> = partitions
        .iter()
        .filter(|part| part["recursive"] == false)
        .flat_map(|part| part["targets_hex"].as_array().unwrap().iter())
        .map(|target| target.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        exact,
        [&source, &outer, &deep]
            .into_iter()
            .flat_map(|dir| [hex(&dir.join("a")), hex(&dir.join("b"))])
            .chain(["c", "d", "e"].map(|name| hex(&source.join(name))))
            .collect()
    );

    let run = |prefix: &str, page: &Value| {
        pipe(
            &[
                "capture-partitions",
                db,
                keys,
                "domain.synthetic",
                prefix,
                "--metadata-only",
            ],
            &serde_json::to_vec(page).unwrap(),
        )
    };
    let mut complete: Value = serde_json::from_slice(&plan("32", "40").stdout).unwrap();
    let mut overlap = complete.clone();
    overlap["partitions"][0]["targets_hex"] = json!([hex(&outer)]);
    let refused = run("overlap", &overlap);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(!db_path.join("catalog.sqlite").exists());

    let mut captured = 0;
    for (index, page) in pages.iter().enumerate() {
        assert_eq!(page["schema_version"], 4);
        assert_eq!(page["entry_budget"], 4);
        let out = run(&format!("refined-{}", index + 1), page);
        assert!(out.status.success(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        let receipt: Value = serde_json::from_str(text).unwrap();
        assert_eq!(receipt["entry_budget"], 4);
        assert_eq!(receipt["plan_page"], page["page"]);
        for row in receipt["receipts"].as_array().unwrap() {
            assert_eq!(row["metadata_complete"], true);
            assert_eq!(row["observation_status"], "not_requested");
            captured += row["candidates"].as_u64().unwrap();
        }
    }
    assert_eq!(captured, wanted.len() as u64);
    complete["partitions"] = json!([{"recursive": true, "targets_hex": [hex(&modest)]}]);
    complete["page"]["total_partitions"] = json!(1);
    complete["entry_budget"] = json!(1);
    let limited = run("tighter", &complete);
    assert_eq!(limited.status.code(), Some(2), "{limited:?}");
    let receipt: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(receipt["receipts"][0]["metadata_complete"], false);
    let review = pipe(
        &[
            "capture-partitions",
            db,
            keys,
            "domain.synthetic",
            "tighter",
            "--metadata-only",
            "--review",
            "--metadata-details",
        ],
        &serde_json::to_vec(&complete).unwrap(),
    );
    assert_eq!(review.status.code(), Some(2), "{review:?}");
    let details: Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(
        details["pages"][0]["incomplete_metadata_details"],
        json!([{
            "partition":1, "candidates":0, "skipped":{"budget_exhausted":1},
            "stopped_by":"entry_limit"
        }])
    );

    let exhausted = plan("32", "7");
    assert_eq!(exhausted.status.code(), Some(2), "{exhausted:?}");
    let partial: Value = serde_json::from_slice(&exhausted.stdout).unwrap();
    assert_eq!(partial["complete_directory_listing"], false);
    assert_eq!(partial["stopped_by"], "entry_limit");
    assert!(partial["partitions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["recursive"] == true && entry["targets_hex"] == json!([hex(&outer)])
        }));
}

#[test]
fn refined_plan_splits_a_partition_at_the_inventory_path_budget() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let outer = source.join("outer");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    let mut total_path_bytes = 0;
    for branch in ["alpha", "beta"] {
        let mut dir = outer.join(branch);
        for index in 0..7 {
            dir.push(format!("level-{index}-{}", "x".repeat(220)));
        }
        fs::create_dir_all(&dir).unwrap();
        for index in 0..2600 {
            let file = dir.join(format!("unprofiled-{index:04}"));
            total_path_bytes += file.as_os_str().as_encoded_bytes().len();
            fs::File::create_new(file).unwrap();
        }
    }
    assert!(total_path_bytes > ds_discovery::MAX_SCAN_PATH_BYTES);
    assert!(total_path_bytes / 2 < ds_discovery::MAX_SCAN_PATH_BYTES);
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = |budget| {
        cli(&[
            "scan-partitions",
            "--page-size",
            "1",
            "--refine-entry-limits",
            "--max-entries",
            budget,
            "--",
            root,
        ])
    };
    let output = plan("10000");
    assert!(output.status.success(), "{output:?}");
    let pages: Vec<Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(pages.len(), 2);
    for (page, branch) in pages.iter().zip(["alpha", "beta"]) {
        let target = ds_domain::path_hex(outer.join(branch).as_os_str().as_encoded_bytes());
        assert_eq!(
            page["partitions"],
            json!([{"recursive": true, "targets_hex": [target]}])
        );
        assert_eq!(page["complete_directory_listing"], true);
    }
    let receipt = pipe(
        &[
            "capture-partitions",
            db,
            keys,
            "domain.synthetic",
            "long-paths",
            "--metadata-only",
            "--plan-stream",
        ],
        &output.stdout,
    );
    assert!(receipt.status.success(), "{receipt:?}");
    let receipt: Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(receipt["saved_partitions"], 2);
    let coverage = query(&[
        "capture-format-coverage",
        db,
        keys,
        "domain.synthetic",
        "long-paths-scan-00001",
        "--scan",
        "long-paths-scan-00002",
    ]);
    for row in coverage["captures"].as_array().unwrap() {
        assert_eq!(row["metadata_complete"], true);
        assert_eq!(row["candidates"], 2600);
        assert_eq!(row["coverage"]["awaiting_observation"], 2600);
    }

    let partial = plan("1");
    assert_eq!(partial.status.code(), Some(2), "{partial:?}");
    let partial: Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(partial["complete_directory_listing"], false);
    assert_eq!(partial["stopped_by"], "path_byte_limit");
    assert_eq!(
        partial["partitions"][0]["targets_hex"],
        json!([ds_domain::path_hex(outer.as_os_str().as_encoded_bytes())])
    );
}

#[test]
fn partition_credential_survey_replays_rule_counts_and_missing_captures() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    for branch in ["a", "b", "c"] {
        fs::create_dir_all(source.join(branch)).unwrap();
    }
    for file in ["a/.env", "c/.env"] {
        fs::write(source.join(file), br#"{"token":"CANARY"}"#).unwrap();
    }
    fs::write(source.join("b/plain"), br#"{"ordinary":42}"#).unwrap();
    fs::write(source.join("b/opaque"), b"\0\xffCANARY").unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let base = [
        "capture-partitions",
        db,
        keys,
        "domain.synthetic",
        "survey",
        "--plan-stream",
    ];
    let run =
        |before: &[&str], flags: &[&str]| pipe(&[&base[..], before, flags].concat(), &plan.stdout);
    let survey_flags = [
        "--metadata-only",
        "--credential-survey-all",
        "--profile",
        "dotenv",
    ];
    let refused = run(&[], &survey_flags);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty());
    assert!(!db_path.join("catalog.sqlite").exists());
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        serde_json::from_str(text).unwrap()
    };
    decode(run(&[], &["--metadata-only", "--until-page", "2"]), 2);
    let early = decode(run(&[], &survey_flags), 2);
    assert_eq!(early["scans_through"], 2);
    assert_eq!(early["through"], 0);
    assert_eq!(early["pages"][2]["missing_partitions"], json!([3]));
    assert_eq!(
        early["credential_survey"]["capture"][0]["unassessed_reasons"],
        json!([{"reason": "awaiting_observation", "count": 3}])
    );
    assert_eq!(
        early["credential_survey"]["profile"][0]["counts"],
        json!({"observed": 0, "no_match": 0, "unassessed": 1})
    );
    decode(run(&[], &["--metadata-only"]), 0);
    decode(run(&[], &["--observe-pending"]), 0);
    fs::rename(&source, fixture.0.join("moved")).unwrap();
    let latest = decode(run(&[], &["--metadata-only", "--credential-survey-all"]), 2);
    assert_eq!(latest["scans_through"], 3);
    assert_eq!(latest["through"], 4);
    let rule = &latest["credential_survey"]["capture"][0];
    assert_eq!(rule["label"], "potential-credential-field");
    assert_eq!(
        rule["counts"],
        json!({"observed": 2, "no_match": 1, "unassessed": 1})
    );
    assert_eq!(
        rule["unassessed_reasons"],
        json!([{"reason": "opaque", "count": 1}])
    );
    assert_eq!(
        latest["pages"][1]["credential_survey"]["capture"][0]["counts"],
        json!({"observed": 0, "no_match": 1, "unassessed": 1})
    );
    let narrowed = decode(run(&[], &survey_flags), 0);
    assert_eq!(
        narrowed["credential_survey"]["capture"],
        latest["credential_survey"]["capture"]
    );
    assert_eq!(
        narrowed["credential_survey"]["profile"][0]["counts"],
        json!({"observed": 2, "no_match": 0, "unassessed": 0})
    );
    let replay_flags = [&survey_flags[..], &["--through", "0"]].concat();
    let replay = decode(run(&["--scans-through", "2"], &replay_flags), 2);
    assert_eq!(replay, early);
    let page_flags = [
        "--metadata-only",
        "--credential-survey-page",
        "1",
        "--profile",
        "dotenv",
    ];
    let output = run(&[], &page_flags);
    let snapshot =
        ds_domain::formats::occurrence_review::partition_credential_survey::Snapshot::decode(
            &output.stdout,
        )
        .unwrap();
    assert!(snapshot.complete());
    assert_eq!(snapshot.cutoffs.scans, 3);
    assert_eq!(snapshot.cutoffs.observations, 4);
    assert_eq!(
        decode(output, 0)["survey"],
        narrowed["pages"][0]["credential_survey"]
    );
    let refused = terminal(&[&base[..], &page_flags].concat(), &plan.stdout);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty());
    let missing = run(
        &["--scans-through", "2"],
        &[
            "--metadata-only",
            "--credential-survey-page",
            "3",
            "--through",
            "0",
        ],
    );
    assert_eq!(
        decode(missing, 2)["partitions"],
        json!([{"status":"missing"}])
    );
    assert!(cli(&["verify", db, keys, "domain.synthetic"])
        .status
        .success());
}

fn pipe(args: &[&str], input: &[u8]) -> Output {
    pipe_after(args, input, Duration::ZERO)
}

fn pipe_after(args: &[&str], input: &[u8], delay: Duration) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    child.wait_with_output().unwrap()
}

fn terminal(args: &[&str], input: &[u8]) -> Output {
    let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: posix_openpt takes only the open flags and returns a fresh descriptor on success.
    let master = unsafe { libc::posix_openpt(flags) };
    assert!(master >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the successful call returned a fresh descriptor that this File now owns.
    let mut master = unsafe { fs::File::from_raw_fd(master) };
    let fd = master.as_raw_fd();
    // SAFETY: fd is an open pseudoterminal master.
    assert_eq!(unsafe { libc::grantpt(fd) }, 0);
    // SAFETY: the master is still live. The peer ioctl takes open flags and returns a fresh slave.
    let slave = unsafe {
        assert_eq!(libc::unlockpt(fd), 0);
        libc::ioctl(fd, libc::TIOCGPTPEER, flags)
    };
    assert!(slave >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: the successful ioctl returned an owned descriptor.
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(slave))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Err(error) = child.stdin.take().unwrap().write_all(input) {
        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
    }
    let mut stdout = Vec::new();
    if let Err(error) = master.read_to_end(&mut stdout) {
        // Linux reports EIO once the last descriptor for the slave closes.
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
    }
    Output {
        stdout,
        ..child.wait_with_output().unwrap()
    }
}

#[test]
fn partition_locator_replays_pinned_evidence_in_a_terminal() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let selected = source.join("a");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    fs::create_dir_all(&selected).unwrap();
    fs::create_dir(source.join("b")).unwrap();
    for ordinal in 0..17 {
        fs::write(
            selected.join(format!("config-{ordinal:02}")),
            br#"{"token":"CANARY"}"#,
        )
        .unwrap();
    }
    let exact = source.join("top-level");
    fs::write(&exact, br#"{"token":"CANARY"}"#).unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let base = [
        "capture-partitions",
        db,
        keys,
        "domain.synthetic",
        "location",
        "--plan-stream",
    ];
    let run = |flags: &[&'static str]| [&base[..], flags].concat();
    let locate = |position, scans, observations| {
        run(&[
            "--scans-through",
            scans,
            "--locate-evidence-partition",
            position,
            "--",
            "json-object",
            "credential-value-literal",
            "--profile",
            "unprofiled-file",
            "--through",
            observations,
        ])
    };
    let refused = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let first = locate("1", "1", "17");
    refused(terminal(&first, &plan.stdout));
    let gap = |observations| {
        run(&[
            "--scans-through",
            "1",
            "--locate-read-gap-partition",
            "1",
            "--",
            "awaiting-observation",
            "--profile",
            "unprofiled-file",
            "--through",
            observations,
        ])
    };
    let pending = gap("0");
    refused(terminal(&pending, &plan.stdout));
    assert!(!db_path.join("catalog.sqlite").exists());
    decode(pipe(&run(&["--until-page", "1"]), &plan.stdout), 2);
    let catalog_path = db_path.join("catalog.sqlite");
    let catalog_before = fs::read(&catalog_path).unwrap();
    refused(pipe(&first, &plan.stdout));
    refused(pipe(&pending, &plan.stdout));
    refused(terminal(&locate("1", "0", "17"), &plan.stdout));
    refused(terminal(&locate("2", "1", "17"), &plan.stdout));
    let altered = std::str::from_utf8(&plan.stdout)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    refused(terminal(&first, altered.as_bytes()));

    let first_page = decode(terminal(&first, &plan.stdout), 0);
    assert_eq!(first_page["partition"], 1);
    assert_eq!(first_page["scans_through"], 1);
    assert_eq!(first_page["evidence"]["window"]["through"], 17);
    assert_eq!(first_page["evidence"]["window"]["next_after"], 15);
    assert_eq!(first_page["items"].as_array().unwrap().len(), 16);
    let last = selected.join("config-16");
    let last_path = last.to_str().unwrap();
    let gap_page = decode(terminal(&pending, &plan.stdout), 0);
    assert_eq!(gap_page["scans_through"], 1);
    assert_eq!(gap_page["read_gaps"]["window"]["through"], 0);
    assert_eq!(gap_page["read_gaps"]["window"]["next_after"], 15);
    assert_eq!(gap_page["read_gaps"]["matching_occurrences"], 17);
    assert_eq!(gap_page["items"].as_array().unwrap().len(), 16);
    assert_eq!(gap_page["items"][0]["gap"], "awaiting_observation");
    assert!(gap_page["items"][0].get("observation_sequence").is_none());
    let gap_tail = [&pending[..], &["--after", "15"]].concat();
    let without_scan_cutoff = [&base[..], &gap_tail[base.len() + 2..]].concat();
    refused(terminal(&without_scan_cutoff, &plan.stdout));
    let last_gap = decode(terminal(&gap_tail, &plan.stdout), 0);
    assert_eq!(last_gap["items"][0]["path"], last_path);
    assert_eq!(last_gap["items"][0]["status"], "matched");
    let after_observation = decode(terminal(&gap("17"), &plan.stdout), 0);
    assert_eq!(after_observation["read_gaps"]["matching_occurrences"], 0);
    assert_eq!(after_observation["metadata_complete"], Value::Null);
    let continuation = [&first[..], &["--after", "15"]].concat();
    let tail = decode(terminal(&continuation, &plan.stdout), 0);
    assert_eq!(tail["items"][0]["path"], last_path);
    assert_eq!(tail["items"][0]["status"], "matched");
    fs::write(&last, br#"{"token":"different-CANARY"}"#).unwrap();
    fs::rename(source.join("b"), fixture.0.join("moved-b")).unwrap();
    let unresolved = decode(terminal(&continuation, &plan.stdout), 2);
    assert_eq!(unresolved["items"][0]["status"], "unresolved");
    assert!(unresolved["items"][0].get("path").is_none());
    let unresolved_gap = decode(terminal(&gap_tail, &plan.stdout), 2);
    assert_eq!(unresolved_gap["items"][0]["status"], "unresolved");
    assert_eq!(unresolved_gap["items"][0]["gap"], "awaiting_observation");
    assert!(unresolved_gap["items"][0].get("path").is_none());
    let location_only = [&continuation[..], &["--include-location-only"]].concat();
    let resolved = decode(terminal(&location_only, &plan.stdout), 2);
    assert_eq!(resolved["items"][0]["status"], "location_only");
    assert_eq!(resolved["items"][0]["location_path"], last_path);
    assert_eq!(
        resolved["items"][0]["observation_sequence"],
        tail["items"][0]["observation_sequence"]
    );

    let empty = decode(terminal(&locate("1", "1", "0"), &plan.stdout), 0);
    assert_eq!(empty["metadata_complete"], Value::Null);
    assert_eq!(empty["items"], json!([]));
    assert_eq!(fs::read(catalog_path).unwrap(), catalog_before);
    // Complete just the exact-file page. The missing recursive partition stays out of the lookup.
    decode(pipe(&run(&["--from-page", "3"]), &plan.stdout), 2);
    let exact_result = decode(terminal(&locate("3", "2", "18"), &plan.stdout), 0);
    assert_eq!(exact_result["items"][0]["path"], exact.to_str().unwrap());
    assert_eq!(exact_result["items"][0]["status"], "matched");
}

#[test]
fn partition_stream_binds_all_pages_and_resumes_with_global_scan_positions() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    let first = source.join("first-CANARY");
    let second = source.join("second-CANARY");
    let third = source.join("third-CANARY");
    fs::create_dir(&db_path).unwrap();
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o700)).unwrap();
    for path in [&first, &second, &third] {
        fs::create_dir_all(path).unwrap();
        fs::write(path.join("config"), br#"{"token":"CANARY"}"#).unwrap();
    }
    for index in 0..28 {
        let path = source.join(format!("later-{index:02}-CANARY"));
        fs::create_dir(&path).unwrap();
        for file in 0..4 {
            fs::write(path.join(format!("fixture-{file}")), b"synthetic CANARY").unwrap();
        }
    }
    fs::write(source.join("file-CANARY"), b"synthetic CANARY").unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = cli(&[
        "scan-partitions",
        "--refine-entry-limits",
        "--page-size",
        "1",
        "--",
        root,
    ]);
    assert!(plan.status.success(), "{plan:?}");
    let pages: Vec<Value> = std::str::from_utf8(&plan.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(pages.len(), 32);
    let stream = |pages: &[Value]| {
        pages
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let run = |prefix: &str, input: &[u8], flags: &[&str]| {
        let mut args = vec!["capture-partitions", db, keys, domain, prefix];
        args.extend_from_slice(flags);
        pipe(&args, input)
    };
    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let mode = ["--plan-stream", "--metadata-only"];
    let review_mode = ["--plan-stream", "--metadata-only", "--review"];
    let mut reordered = pages.clone();
    reordered.swap(0, 1);
    let mut overlap = pages.clone();
    let child = ds_domain::path_hex(first.join("config").as_os_str().as_encoded_bytes());
    overlap[31]["partitions"][0]["targets_hex"] = json!([child]);
    let mut different_budget = pages.clone();
    different_budget[31]["entry_budget"] = json!(9999);
    for malformed in [
        stream(&pages[..31]),
        stream(&reordered),
        stream(&overlap),
        stream(&different_budget),
    ] {
        refuse(run("wide", malformed.as_bytes(), &mode));
    }
    refuse(run(
        "wide",
        &plan.stdout,
        &["--plan-stream", "--until-page", "33"],
    ));
    refuse(run("wide", &plan.stdout, &review_mode));
    refuse(run(
        "wide",
        &plan.stdout,
        &[
            "--plan-stream",
            "--metadata-only",
            "--review",
            "--until-page",
            "1",
        ],
    ));
    assert!(!db_path.join("catalog.sqlite").exists());

    let paused = decode(
        run(
            "wide",
            &plan.stdout,
            &["--plan-stream", "--metadata-only", "--until-page", "1"],
        ),
        2,
    );
    assert_eq!(paused["status"], "page_limit");
    assert_eq!(paused["planned_pages"], 32);
    assert_eq!(paused["planned_partitions"], 32);
    assert_eq!(paused["saved_partitions"], 1);
    assert_eq!(paused["pages"][0]["first_partition"], 1);
    assert_eq!(paused["pages"][0]["format_coverage_through"], 0);
    assert_eq!(paused["pages"][0]["metadata_complete"], true);
    assert_eq!(paused["pages"][0]["content_complete"], false);

    let mut changed = pages.clone();
    changed[31]["partitions"][0]["targets_hex"] = json!([ds_domain::path_hex(
        source.join("changed-CANARY").as_os_str().as_encoded_bytes()
    )]);
    let catalog_file = db_path.join("catalog.sqlite");
    let before_review = fs::read(&catalog_file).unwrap();
    let moved_source = fixture.0.join("moved-source");
    fs::rename(&source, &moved_source).unwrap();
    let review = decode(run("wide", &plan.stdout, &review_mode), 2);
    assert_eq!(review["status"], "reviewed");
    assert_eq!(review["planned_pages"], 32);
    assert_eq!(review["saved_partitions"], 1);
    assert_eq!(review["missing_partitions"], 31);
    assert_eq!(
        review["pages"][0]["incomplete_content_partitions"],
        json!([1])
    );
    assert_eq!(review["pages"][0]["format_coverage_through"], 0);
    assert_eq!(review["pages"][31]["missing_partitions"], json!([32]));
    refuse(run("wide", stream(&changed).as_bytes(), &review_mode));
    refuse(run(
        "wide",
        &plan.stdout,
        &["--plan-stream", "--with-headers", "--review"],
    ));
    assert!(fs::read(&catalog_file).unwrap() == before_review);
    fs::rename(&moved_source, &source).unwrap();

    refuse(run("wide", stream(&changed).as_bytes(), &mode));
    refuse(run(
        "wide",
        pages[0].to_string().as_bytes(),
        &["--metadata-only"],
    ));
    refuse(run(
        "wide",
        &plan.stdout,
        &["--plan-stream", "--with-headers"],
    ));

    let content = decode(
        run(
            "content",
            &plan.stdout,
            &["--plan-stream", "--until-page", "1"],
        ),
        2,
    );
    assert_eq!(content["pages"][0]["format_coverage_through"], 1);
    assert_eq!(content["pages"][0]["partial"], false);
    assert_eq!(content["pages"][0]["content_complete"], true);
    let review = decode(
        run("content", &plan.stdout, &["--plan-stream", "--review"]),
        2,
    );
    assert_eq!(review["pages"][0]["content_complete"], true);

    fs::rename(&first, fixture.0.join("moved-first")).unwrap();
    let resumed = decode(
        pipe_after(
            &[
                "capture-partitions",
                db,
                keys,
                domain,
                "wide",
                "--plan-stream",
                "--metadata-only",
            ],
            &plan.stdout,
            Duration::from_secs(5),
        ),
        0,
    );
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["saved_partitions"], 32);
    assert_eq!(resumed["pages"][0]["reused_without_source_access"], 1);
    assert_eq!(resumed["pages"][31]["first_partition"], 32);
    let coverage = query(&[
        "capture-format-coverage",
        db,
        keys,
        domain,
        "wide-scan-00001",
        "--scan",
        "wide-scan-00032",
    ]);
    assert_eq!(
        coverage["captures"][1]["coverage"]["awaiting_observation"],
        1
    );

    fs::rename(&source, &moved_source).unwrap();
    let replayed = decode(run("wide", &plan.stdout, &mode), 0);
    assert_eq!(replayed["saved_partitions"], 32);
    assert!(replayed["pages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|page| page["reused_without_source_access"] == 1));
    let review = decode(run("wide", &plan.stdout, &review_mode), 0);
    assert_eq!(review["saved_partitions"], 32);
    assert_eq!(review["metadata_complete"], true);
    assert_eq!(review["content_complete"], false);
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn partition_stream_opens_only_the_selected_page_range() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    for leaf in ["a", "b", "c", "d", "e"] {
        let selection = source.join(leaf);
        fs::create_dir_all(&selection).unwrap();
        fs::write(selection.join("extensionless"), br#"{"token":"CANARY"}"#).unwrap();
    }
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = cli(&["scan-partitions", "--page-size", "2", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |prefix, input: &[u8], flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            prefix,
            "--plan-stream",
        ];
        args.extend_from_slice(flags);
        pipe(&args, input)
    };
    let selected = |prefix, flags: &[&str]| {
        let output = run(prefix, &plan.stdout, flags);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let refuse = |output: Output| {
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
    };
    for flags in [
        &["--from-page", "4"][..],
        &["--from-page", "3", "--until-page", "2"],
        &["--from-page", "2", "--review"],
    ] {
        refuse(run("window", &plan.stdout, flags));
    }
    assert!(!db_path.join("catalog.sqlite").exists());

    fs::rename(source.join("a"), fixture.0.join("moved-a")).unwrap();
    let range = ["--from-page", "2", "--until-page", "2"];
    let metadata_flags = [&["--metadata-only"][..], &range].concat();
    let metadata = selected("window", &metadata_flags);
    assert_eq!(metadata["status"], "page_limit");
    assert_eq!(metadata["page_window"], json!({"first":2,"last":2}));
    assert_eq!(metadata["planned_partitions"], 5);
    assert_eq!(metadata["selected_partitions"], 2);
    assert_eq!(metadata["pages"][0]["page"], 2);
    assert_eq!(metadata["pages"][0]["first_partition"], 3);
    assert_eq!(metadata["saved_partitions"], 2);
    let bound = selected("conflicted", &["--metadata-only", "--until-page", "1"]);
    assert_eq!(bound["status"], "page_limit");
    assert!(cli(&[
        "scan",
        "--save",
        db,
        keys,
        domain,
        "conflicted-scan-00003",
        "--",
        source.join("e").to_str().unwrap(),
    ])
    .status
    .success());
    let conflict = selected("conflicted", &metadata_flags);
    assert_eq!(conflict["status"], "capture_refused");
    assert_eq!(conflict["pages"][0]["refused_partition"], 3);
    assert_eq!(
        conflict["pages"][0]["capture_failure"],
        json!({"kind":"scope_conflict"})
    );
    assert_eq!(conflict["saved_partitions"], 0);
    let review = selected("window", &["--metadata-only", "--review"]);
    assert_eq!(review["pages"][0]["missing_partitions"], json!([1, 2]));
    assert_eq!(review["pages"][2]["missing_partitions"], json!([5]));
    let observe_flags = [&["--observe-pending"][..], &range].concat();
    let observed = selected("window", &observe_flags);
    assert_eq!(observed["pages"][0]["recorded_observations"], 2);
    assert_eq!(observed["pages"][0]["first_partition"], 3);
    fs::rename(source.join("c"), fixture.0.join("moved-c")).unwrap();
    fs::rename(source.join("d"), fixture.0.join("moved-d")).unwrap();
    let replayed = selected("window", &observe_flags);
    assert_eq!(replayed["pages"][0]["reused_without_source_access"], 2);

    let tail = ["--from-page", "3"];
    let content = selected("late-content", &tail);
    assert_eq!(content["pages"][0]["content_complete"], true);
    assert_eq!(content["pages"][0]["first_partition"], 5);
    fs::rename(source.join("e"), fixture.0.join("moved-e")).unwrap();
    let replayed = pipe_after(
        &[
            "capture-partitions",
            db,
            keys,
            domain,
            "late-content",
            "--plan-stream",
            "--from-page",
            "3",
        ],
        &plan.stdout,
        Duration::from_secs(5),
    );
    assert_eq!(replayed.status.code(), Some(2), "{replayed:?}");
    let replayed: Value = serde_json::from_slice(&replayed.stdout).unwrap();
    assert_eq!(replayed["pages"][0]["reused_without_source_access"], 1);
    assert_eq!(replayed["pages"][0]["format_coverage_through"], 3);

    let mut pages: Vec<Value> = std::str::from_utf8(&plan.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    pages[0]["partitions"][0]["targets_hex"] = json!([ds_domain::path_hex(
        source.join("changed-CANARY").as_os_str().as_encoded_bytes()
    )]);
    let altered = pages
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    refuse(run("window", altered.as_bytes(), &metadata_flags));
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn partition_observation_reuses_saved_versions_and_never_captures_missing_scopes() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    let [small, large, changed] = ["a", "b", "c"].map(|name| {
        let dir = source.join(name);
        fs::create_dir_all(&dir).unwrap();
        dir.join("config-CANARY")
    });
    fs::write(small, br#"{"token":"CANARY"}"#).unwrap();
    fs::write(
        large,
        vec![b' '; ds_domain::formats::MAX_FORMAT_INPUT_BYTES + 1],
    )
    .unwrap();
    fs::write(&changed, br#"{"token":"CANARY-A"}"#).unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |prefix, flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            prefix,
            "--plan-stream",
        ];
        args.extend_from_slice(flags);
        pipe(&args, &plan.stdout)
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let observe = ["--observe-pending"];
    assert_eq!(run("staged", &observe).status.code(), Some(1));
    assert!(!db_path.join("catalog.sqlite").exists());

    decode(
        run(
            "staged",
            &[
                "--metadata-only",
                "--until-page",
                "1",
                "--profile-registry",
                "5",
            ],
        ),
        2,
    );
    let wrong_registry = run("staged", &["--observe-pending", "--profile-registry", "6"]);
    assert_eq!(wrong_registry.status.code(), Some(1));
    assert!(wrong_registry.stdout.is_empty());
    let incomplete = decode(run("staged", &observe), 2);
    assert_eq!(incomplete["profile_registry_version"], 5);
    assert_eq!(incomplete["status"], "missing_capture");
    assert_eq!(incomplete["saved_partitions"], 1);
    assert_eq!(incomplete["pages"][0]["content_complete"], true);
    assert_eq!(incomplete["pages"][0]["recorded_observations"], 1);
    assert_eq!(incomplete["pages"][1]["missing_partition"], 2);
    let review = decode(run("staged", &["--metadata-only", "--review"]), 2);
    assert_eq!(review["missing_partitions"], 2);

    decode(run("staged", &["--metadata-only"]), 0);
    fs::rename(source.join("a"), fixture.0.join("moved-a")).unwrap();
    fs::write(&changed, br#"{"token":"CANARY-B"}"#).unwrap();
    let excluded = decode(
        run("staged", &["--observe-pending", "--profile", "dotenv"]),
        0,
    );
    assert_eq!(excluded["profile"], "dotenv");
    for (index, page) in excluded["pages"].as_array().unwrap().iter().enumerate() {
        assert_eq!(page["profile_coverage"]["candidates"], 0);
        assert_eq!(page["profile_content_complete"], true);
        assert_eq!(page["content_complete"], index == 0);
        assert_eq!(page["format_coverage_through"], 1);
        assert_eq!(page["reused_without_source_access"], 1);
        assert_eq!(page["recorded_observations"], 0);
    }
    let whole = decode(run("staged", &observe), 2);
    assert_eq!(whole["saved_partitions"], 3);
    assert_eq!(whole["pages"][0]["format_coverage_through"], 1);
    assert_eq!(whole["pages"][0]["recorded_observations"], 0);
    assert_eq!(whole["pages"][0]["reused_without_source_access"], 1);
    assert_eq!(whole["pages"][1]["reused_without_source_access"], 1);
    assert_eq!(whole["pages"][1]["content_complete"], false);
    assert_eq!(whole["pages"][2]["reused_without_source_access"], 0);
    assert_eq!(whole["pages"][2]["content_complete"], false);
    assert_eq!(whole["pages"][2]["unresolved_observations"], 1);
    assert_eq!(whole["pages"][0]["unresolved_reasons"], json!({}));
    assert_eq!(
        whole["pages"][2]["unresolved_reasons"],
        json!({"version_mismatch": 1})
    );

    let headers = ["--observe-pending", "--with-headers"];
    let observed = decode(run("staged", &headers), 2);
    assert_eq!(observed["pages"][1]["format_coverage_through"], 2);
    assert_eq!(observed["pages"][1]["reused_without_source_access"], 0);
    assert_eq!(observed["pages"][2]["format_coverage_through"], 2);
    let coverage = query(&[
        "capture-format-coverage",
        db,
        keys,
        domain,
        "staged-scan-00001",
        "--scan",
        "staged-scan-00002",
        "--scan",
        "staged-scan-00003",
    ]);
    assert_eq!(coverage["captures"][0]["coverage"]["observed"], 1);
    assert_eq!(coverage["captures"][1]["prefix_observed"], 1);
    assert_eq!(
        coverage["captures"][2]["coverage"]["awaiting_observation"],
        1
    );
    fs::rename(source.join("b"), fixture.0.join("moved-b")).unwrap();
    let replay = decode(run("staged", &headers), 2);
    assert_eq!(replay["pages"][1]["reused_without_source_access"], 1);
    assert_eq!(replay["pages"][1]["content_complete"], false);
    assert_eq!(replay["pages"][2]["format_coverage_through"], 2);
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn partition_page_impact_authenticates_the_plan_and_replays_its_declared_workloads() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    for subdir in ["a", "b", "c"] {
        let selection = source.join(subdir);
        fs::create_dir_all(&selection).unwrap();
        fs::write(selection.join("file-CANARY"), br#"{"token":"CANARY"}"#).unwrap();
    }
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let prefix = "staged";
    let plan = cli(&["scan-partitions", "--page-size", "2", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |input: &[u8], flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            prefix,
            "--plan-stream",
        ];
        args.extend_from_slice(flags);
        pipe(&args, input)
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let refuse = |out: Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    };
    let effective = "2099-06-03T00:00:00Z";
    let query_flags = [
        "--metadata-only",
        "--impact-page",
        "1",
        "--",
        "json-object",
        "credential-value-literal",
        "--as-of",
        effective,
    ];
    let plan_flags = [
        "--metadata-only",
        "--impact-all",
        "--",
        "json-object",
        "credential-value-literal",
        "--as-of",
        effective,
    ];
    let evidence_flags = [
        "--metadata-only",
        "--evidence-all",
        "--",
        "json-object",
        "credential-value-literal",
    ];
    let partition_flags = [
        "--metadata-only",
        "--evidence-partition",
        "3",
        "--",
        "json-object",
        "credential-value-literal",
    ];
    let gap_flags = ["--metadata-only", "--read-gap-all", "--", "any"];
    let page_snapshot = |page, flags: &[&str]| {
        let mut args = vec!["--metadata-only"];
        args.extend_from_slice(flags);
        args.extend([
            "--read-gap-snapshot",
            page,
            "--",
            "any",
            "--profile",
            "unprofiled-file",
        ]);
        run(&plan.stdout, &args)
    };
    let decode_snapshot = |output: Output, expected| {
        assert!(
            ds_domain::formats::occurrence_review::partition_read_gaps::Snapshot::decode(
                &output.stdout
            )
            .is_some(),
            "{output:?}"
        );
        decode(output, expected)
    };
    refuse(run(&plan.stdout, &query_flags));
    refuse(run(&plan.stdout, &evidence_flags));
    refuse(run(&plan.stdout, &partition_flags));
    refuse(run(&plan.stdout, &gap_flags));
    refuse(page_snapshot("2", &[]));
    assert!(!db_path.join("catalog.sqlite").exists());
    decode(
        run(&plan.stdout, &["--metadata-only", "--until-page", "1"]),
        2,
    );
    let mut second_page = query_flags;
    second_page[2] = "2";
    refuse(run(&plan.stdout, &second_page));
    refuse(run(&plan.stdout, &partition_flags));
    let incomplete = decode(run(&plan.stdout, &plan_flags), 2);
    assert_eq!(incomplete["saved_partitions"], 2);
    assert_eq!(incomplete["pages"][1]["missing_partitions"], json!([3]));
    assert_eq!(incomplete["pages"][1]["affected_partitions"], json!([]));
    assert_eq!(incomplete["pages"][1]["impact"]["affected_captures"], 0);
    let review_flags = ["--metadata-only", "--review"];
    let incomplete_review = decode(run(&plan.stdout, &review_flags), 2);
    assert_eq!(incomplete_review["scans_through"], 2);
    assert_eq!(incomplete_review["through"], 0);
    assert_eq!(
        incomplete_review["pages"][1]["missing_partitions"],
        json!([3])
    );
    let incomplete_evidence = decode(run(&plan.stdout, &evidence_flags), 2);
    assert_eq!(
        incomplete_evidence["pages"][0]["coverage"]["awaiting_observation"],
        2
    );
    assert_eq!(
        incomplete_evidence["pages"][1]["missing_partitions"],
        json!([3])
    );
    let incomplete_gaps = decode(run(&plan.stdout, &gap_flags), 2);
    assert_eq!(incomplete_gaps["mode"], "partition_plan_read_gaps");
    assert_eq!(incomplete_gaps["matching_occurrences"], 2);
    assert_eq!(incomplete_gaps["matching_partitions"], 2);
    assert_eq!(incomplete_gaps["coverage"]["awaiting_observation"], 2);
    assert_eq!(
        incomplete_gaps["pages"][1]["missing_partitions"],
        json!([3])
    );
    assert_eq!(incomplete_gaps["pages"][1]["matches"], json!([]));
    let first = decode_snapshot(page_snapshot("1", &[]), 2);
    assert_eq!(first["cutoffs"], json!({"scans":2,"observations":0}));
    assert_eq!(first["partitions"].as_array().unwrap().len(), 2);
    assert_eq!(
        first["partitions"][0]["profile_reads"]["coverage"]["awaiting_observation"],
        1
    );
    let missing = decode_snapshot(page_snapshot("2", &[]), 2);
    assert_eq!(missing["page"]["first_partition"], 3);
    assert_eq!(missing["partitions"], json!([{"status":"missing"}]));
    refuse(page_snapshot("3", &[]));
    refuse(run(
        &plan.stdout,
        &["--metadata-only", "--read-gap-partition", "3", "--", "any"],
    ));
    decode(run(&plan.stdout, &["--metadata-only"]), 0);
    decode(run(&plan.stdout, &["--observe-pending"]), 0);
    let pinned_missing = decode_snapshot(page_snapshot("2", &["--scans-through", "2"]), 2);
    assert_eq!(pinned_missing["partitions"], missing["partitions"]);
    let now_saved = decode_snapshot(page_snapshot("2", &[]), 0);
    assert_eq!(now_saved["partitions"][0]["status"], "saved");
    assert_eq!(
        now_saved["partitions"][0]["profile_reads"]["coverage"]["observed"],
        1
    );
    let evidence_without_declarations = decode(run(&plan.stdout, &evidence_flags), 0);
    assert_eq!(evidence_without_declarations["matching_occurrences"], 3);
    assert_eq!(
        evidence_without_declarations["pages"][1]["matches"],
        json!([
            {"partition":3,"occurrences":1,"prefixes":0}
        ])
    );

    let declare = |scan: &str, workload| {
        let ns = ds_domain::graph::timestamp("2099-06-02T00:00:00Z")
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap();
        let declarations =
            json!([{"workload":workload,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}]);
        let lineage = pipe(
            &["lineage-snapshot", db, keys, domain, scan],
            declarations.to_string().as_bytes(),
        );
        assert!(lineage.status.success(), "{lineage:?}");
        let stored = pipe(&["put-lineage", db, keys, domain, scan], &lineage.stdout);
        assert!(stored.status.success(), "{stored:?}");
    };
    declare("staged-scan-00001", 7);
    declare("staged-scan-00002", 8);
    declare("staged-scan-00003", 7);
    fs::rename(&source, fixture.0.join("moved-source")).unwrap();
    let catalog_file = db_path.join("catalog.sqlite");
    let before = fs::read(&catalog_file).unwrap();
    let prior_cutoff = incomplete_gaps["through"].as_i64().unwrap().to_string();
    let prior_scans = incomplete_gaps["scans_through"]
        .as_i64()
        .unwrap()
        .to_string();
    let saved_gaps = decode(
        run(
            &plan.stdout,
            &[gap_flags.as_slice(), &["--through", &prior_cutoff]].concat(),
        ),
        2,
    );
    assert_eq!(saved_gaps["matching_occurrences"], 3);
    assert_eq!(saved_gaps["pages"][1]["matches"][0]["partition"], 3);
    let frozen_gaps = decode(
        run(
            &plan.stdout,
            &[
                &["--scans-through", prior_scans.as_str()][..],
                gap_flags.as_slice(),
                &["--through", &prior_cutoff],
            ]
            .concat(),
        ),
        2,
    );
    assert_eq!(frozen_gaps, incomplete_gaps);
    let frozen_review = decode(
        run(
            &plan.stdout,
            &[
                "--metadata-only",
                "--review",
                "--scans-through",
                &prior_scans,
                "--through",
                &prior_cutoff,
            ],
        ),
        2,
    );
    assert_eq!(frozen_review, incomplete_review);
    let frozen_impact = decode(
        run(
            &plan.stdout,
            &[
                &["--scans-through", prior_scans.as_str()][..],
                plan_flags.as_slice(),
                &["--through", &prior_cutoff, "--references-through", "0"],
            ]
            .concat(),
        ),
        2,
    );
    assert_eq!(frozen_impact, incomplete);
    refuse(run(
        &plan.stdout,
        &[
            &["--scans-through", prior_scans.as_str()][..],
            second_page.as_slice(),
        ]
        .concat(),
    ));
    refuse(run(
        &plan.stdout,
        &[
            "--metadata-only",
            "--scans-through",
            &prior_scans,
            "--read-gap-partition",
            "3",
            "--",
            "any",
            "--through",
            &prior_cutoff,
        ],
    ));
    let current_gaps = decode(run(&plan.stdout, &gap_flags), 0);
    assert_eq!(current_gaps["matching_occurrences"], 0);
    let gap_page = run(
        &plan.stdout,
        &[
            "--metadata-only",
            "--read-gap-partition",
            "3",
            "--",
            "any",
            "--through",
            &prior_cutoff,
        ],
    );
    assert_eq!(gap_page.status.code(), Some(0), "{gap_page:?}");
    let gap_rows = decode(
        pipe(
            &["from-occurrence-format-review", "read-gaps"],
            &gap_page.stdout,
        ),
        0,
    );
    assert_eq!(gap_rows["result"]["matching_occurrences"], 1);
    assert_eq!(
        gap_rows["result"]["items"][0]["gap"],
        "awaiting_observation"
    );
    let partition =
        |extra: &[&str]| run(&plan.stdout, &[partition_flags.as_slice(), extra].concat());
    let details = partition(&["--with-references"]);
    let page = decode(details.clone(), 0);
    assert_eq!(page["capture"]["sequence"], 3);
    assert_eq!(page["items"][0]["position"]["ordinal"], 0);
    assert_eq!(page["items"][0]["observation"]["sequence"], 3);
    assert_eq!(page["workload_references"]["through"], 3);
    let equivalent = decode(
        cli(&[
            "review-occurrence-formats",
            db,
            keys,
            domain,
            "staged-scan-00003",
            "--evidence",
            "json-object",
            "--evidence",
            "credential-value-literal",
            "--with-references",
        ]),
        0,
    );
    assert_eq!(page, equivalent);
    let counted = decode(
        partition(&[
            "--profile",
            "unprofiled-file",
            "--count-matches",
            "--through",
            "3",
            "--references-through",
            "3",
        ]),
        0,
    );
    assert_eq!(counted["schema_version"], 9);
    assert_eq!(counted["items"], page["items"]);
    assert_eq!(
        counted["evidence_matches"],
        json!({"occurrences":1,"prefixes":0,"before_page":0})
    );
    let replayed = decode(
        pipe(
            &[
                "from-occurrence-format-review",
                "impact",
                "json-object",
                "credential-value-literal",
                "--as-of",
                effective,
            ],
            &details.stdout,
        ),
        0,
    );
    assert_eq!(replayed["result"]["workloads"], json!([7]));
    refuse(partition(&["--after", "0"]));
    refuse(partition(&[
        "--after",
        "0",
        "--through",
        "3",
        "--with-references",
    ]));
    let tail = decode(
        partition(&[
            "--after",
            "0",
            "--through",
            "3",
            "--references-through",
            "3",
        ]),
        0,
    );
    assert_eq!(tail["items"], json!([]));
    assert_eq!(tail["window"]["through"], 3);
    let prior = decode(partition(&["--through", "1"]), 0);
    assert_eq!(prior["items"], json!([]));
    assert_eq!(prior["coverage"]["awaiting_observation"], 1);
    assert_eq!(
        decode(run(&plan.stdout, &evidence_flags), 0),
        evidence_without_declarations
    );
    let evidence_pinned = decode(
        run(
            &plan.stdout,
            &[evidence_flags.as_slice(), &["--through", "1"]].concat(),
        ),
        2,
    );
    assert_eq!(evidence_pinned["matching_occurrences"], 1);
    assert_eq!(
        evidence_pinned["pages"][1]["coverage"]["awaiting_observation"],
        1
    );
    let scoped = decode(
        run(
            &plan.stdout,
            &[
                evidence_flags.as_slice(),
                &["--through", "1", "--profile", "dotenv"],
            ]
            .concat(),
        ),
        0,
    );
    assert_eq!(scoped["matching_occurrences"], 0);
    assert_eq!(scoped["coverage"]["awaiting_observation"], 2);
    assert_eq!(scoped["profile_coverage"]["awaiting_observation"], 0);
    let gaps = decode(
        run(
            &plan.stdout,
            &[
                gap_flags.as_slice(),
                &["--through", "1", "--profile", "unprofiled-file"],
            ]
            .concat(),
        ),
        2,
    );
    assert_eq!(gaps["matching_occurrences"], 2);
    assert_eq!(gaps["profile_coverage"]["awaiting_observation"], 2);
    let impact = decode(run(&plan.stdout, &query_flags), 0);
    assert_eq!(impact["result"]["through"], 3);
    assert_eq!(impact["result"]["references_through"], 3);
    assert_eq!(impact["result"]["captures"][0]["workloads"], json!([7]));
    assert_eq!(impact["result"]["captures"][1]["workloads"], json!([8]));
    assert_eq!(impact["result"]["captures"].as_array().unwrap().len(), 2);
    let pinned = decode(
        run(
            &plan.stdout,
            &[
                query_flags.as_slice(),
                &["--through", "1", "--references-through", "1"],
            ]
            .concat(),
        ),
        0,
    );
    assert_eq!(pinned["result"]["through"], 1);
    assert_eq!(pinned["result"]["references_through"], 1);
    assert_eq!(pinned["result"]["captures"][0]["workloads"], json!([7]));
    assert_eq!(pinned["result"]["captures"][1]["workloads"], json!([]));
    let second = decode(run(&plan.stdout, &second_page), 0);
    assert_eq!(second["result"]["workloads"], json!([7]));

    let summary = decode(run(&plan.stdout, &plan_flags), 0);
    assert_eq!(summary["through"], 3);
    assert_eq!(summary["references_through"], 3);
    assert_eq!(summary["saved_partitions"], 3);
    assert_eq!(summary["affected_captures"], 3);
    assert_eq!(summary["workload_matches"], 3);
    assert_eq!(summary["planned_pages"], 2);
    assert_eq!(summary["pages"][0]["affected_partitions"], json!([1, 2]));
    assert_eq!(summary["pages"][1]["affected_partitions"], json!([3]));
    assert_eq!(summary["pages"][0]["impact"]["workload_matches"], 2);
    assert_eq!(summary["pages"][1]["impact"]["workload_matches"], 1);
    let summary_pinned = decode(
        run(
            &plan.stdout,
            &[
                plan_flags.as_slice(),
                &["--through", "1", "--references-through", "1"],
            ]
            .concat(),
        ),
        0,
    );
    assert_eq!(summary_pinned["through"], 1);
    assert_eq!(summary_pinned["references_through"], 1);
    assert_eq!(summary_pinned["workload_matches"], 1);
    assert_eq!(
        summary_pinned["pages"][0]["affected_partitions"],
        json!([1])
    );
    assert_eq!(summary_pinned["pages"][1]["affected_partitions"], json!([]));
    assert_eq!(
        summary_pinned["pages"][0]["impact"]["captures_without_references"],
        1
    );
    assert_eq!(summary_pinned["pages"][1]["impact"]["workload_matches"], 0);

    let export = run(
        &plan.stdout,
        &[query_flags.as_slice(), &["--snapshot"]].concat(),
    );
    assert!(export.status.success(), "{export:?}");
    assert_eq!(
        decode(pipe(&["from-capture-format-impact-set"], &export.stdout), 0),
        impact
    );
    let mut wrong_policy = query_flags.to_vec();
    wrong_policy.remove(0);
    refuse(run(&plan.stdout, &wrong_policy));
    refuse(run(
        &plan.stdout,
        &[query_flags.as_slice(), &["--scan", "staged-scan-00003"]].concat(),
    ));
    refuse(run(
        &plan.stdout,
        &[plan_flags.as_slice(), &["--snapshot"]].concat(),
    ));
    let input = std::str::from_utf8(&plan.stdout).unwrap();
    let mut pages = input
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let early = pages.next().unwrap();
    let mut late = pages.next().unwrap();
    late["partitions"][0]["targets_hex"] = json!([ds_domain::path_hex(
        source.join("other-CANARY").as_os_str().as_encoded_bytes()
    )]);
    let altered = format!("{early}\n{late}\n");
    refuse(run(altered.as_bytes(), &query_flags));
    refuse(run(altered.as_bytes(), &plan_flags));
    refuse(run(altered.as_bytes(), &evidence_flags));
    refuse(run(altered.as_bytes(), &partition_flags));
    assert!(fs::read(&catalog_file).unwrap() == before);
}

#[test]
fn observation_resume_reports_a_fresh_cutoff_for_a_mixed_page() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    for (subdir, file) in [("a", ".env"), ("b", "config-CANARY")] {
        let selection = source.join(subdir);
        fs::create_dir_all(&selection).unwrap();
        fs::write(selection.join(file), br#"{"token":"CANARY"}"#).unwrap();
    }
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = cli(&["scan-partitions", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |flags: &[&str], status| -> Value {
        let mut args = vec!["capture-partitions", db, keys, domain, "staged"];
        args.extend_from_slice(flags);
        let out = pipe(&args, &plan.stdout);
        assert_eq!(out.status.code(), Some(status), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        serde_json::from_slice(&out.stdout).unwrap()
    };

    run(&["--metadata-only"], 0);
    let first = run(&["--observe-pending", "--profile", "dotenv"], 0);
    assert_eq!(first["format_coverage_through"], 1);
    assert_eq!(first["profile_content_complete"], true);
    assert_eq!(first["receipts"][0]["recorded_observations"], 1);
    assert_eq!(first["receipts"][1]["reused_without_source_access"], true);
    assert_eq!(first["receipts"][1]["content_complete"], false);
    fs::rename(source.join("a"), fixture.0.join("moved-a")).unwrap();
    let second = run(&["--observe-pending"], 0);
    assert_eq!(second["format_coverage_through"], 2);
    assert_eq!(second["receipts"][0]["reused_without_source_access"], true);
    assert_eq!(second["receipts"][1]["recorded_observations"], 1);
    assert_eq!(second["receipts"][1]["content_complete"], true);

    fs::rename(&source, fixture.0.join("moved-source")).unwrap();
    let replay = run(&["--observe-pending"], 0);
    assert_eq!(replay["format_coverage_through"], 2);
    assert!(replay["receipts"].as_array().unwrap().iter().all(|row| {
        row["reused_without_source_access"] == true && row["recorded_observations"] == 0
    }));
}

#[test]
fn partition_capture_replays_the_bound_plan_and_preserves_it_in_a_copy() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let copy_path = fixture.0.join("copy");
    let source = fixture.0.join("source");
    let directory = source.join("directory-CANARY");
    let other = source.join("other-CANARY");
    for path in [&db_path, &copy_path, &source, &directory, &other] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for path in [
        directory.join("recursive-CANARY"),
        other.join("second-CANARY"),
    ] {
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let certificate = rcgen::generate_simple_self_signed(vec!["partition-CANARY.invalid".into()])
        .unwrap()
        .cert;
    fs::write(source.join("exact-CANARY"), certificate.der()).unwrap();
    let [db, keys, copy, root, child] =
        [&db_path, &keys_path, &copy_path, &source, &directory].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = query(&["scan-partitions", "--", root]);
    assert_eq!(plan["partitions"].as_array().unwrap().len(), 3);

    let run = |db, prefix, flags: &[&str], plan: &Value| {
        let mut args = vec!["capture-partitions", db, keys, domain, prefix];
        args.extend_from_slice(flags);
        pipe(&args, &serde_json::to_vec_pretty(plan).unwrap())
    };
    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty());
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let refuse = |out: std::process::Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    };

    let mut duplicated = plan.clone();
    duplicated["partitions"][1] = plan["partitions"][0].clone();
    refuse(run(db, "batch", &[], &duplicated));
    refuse(run(db, "batch", &["--until", "4"], &plan));
    assert!(!db_path.join("catalog.sqlite").exists());
    let first = decode(
        run(
            db,
            "batch",
            &["--until", "1", "--profile-registry", "4"],
            &plan,
        ),
        2,
    );
    assert_eq!(first["profile_registry_version"], 4);
    assert_eq!(first["status"], "partition_limit");
    assert_eq!(first["receipts"][0]["scan"], "batch-scan-00001");
    assert_eq!(first["receipts"][0]["recorded_observations"], 1);
    assert_eq!(first["receipts"][0]["reused"], false);

    // Change only unstarted work. The original journal must remain available.
    let mut reordered = plan.clone();
    reordered["partitions"].as_array_mut().unwrap().swap(1, 2);
    refuse(run(db, "batch", &[], &reordered));
    refuse(run(db, "batch", &["--with-headers"], &plan));
    refuse(run(db, "batch", &["--metadata-only"], &plan));
    refuse(run(db, "batch", &["--profile-registry", "6"], &plan));
    assert!(
        !cli(&["get-format", db, keys, domain, "batch-format-00002-00000"])
            .status
            .success()
    );
    let final_pass = decode(run(db, "batch", &[], &plan), 0);
    assert_eq!(final_pass["profile_registry_version"], 4);
    assert_eq!(final_pass["status"], "completed");
    assert_eq!(final_pass["receipts"].as_array().unwrap().len(), 3);
    assert_eq!(final_pass["receipts"][0]["reused"], true);
    assert_eq!(
        final_pass["receipts"][0]["reused_without_source_access"],
        true
    );
    assert_eq!(final_pass["receipts"][0]["recorded_observations"], 0);
    assert_eq!(final_pass["receipts"][0]["format_coverage"]["observed"], 1);
    assert_eq!(final_pass["receipts"][0]["content_complete"], true);
    for index in 1..=2 {
        assert_eq!(final_pass["receipts"][index]["reused"], false);
        assert_eq!(
            final_pass["receipts"][index]["reused_without_source_access"],
            false
        );
        assert_eq!(final_pass["receipts"][index]["recorded_observations"], 1);
    }
    for (run, label) in [
        ("batch-format-00001-00000", "json-object"),
        ("batch-format-00003-00000", "certificate-der"),
    ] {
        let report = cli(&["get-format", db, keys, domain, run]);
        assert!(report.status.success(), "{report:?}");
        assert!(!String::from_utf8_lossy(&report.stdout).contains("CANARY"));
        let snapshot = ds_domain::formats::FormatSnapshot::decode(&report.stdout).unwrap();
        let sample = snapshot.sample_evidence(0).unwrap();
        assert!(sample.observations.contains(&label), "{sample:?}");
    }
    let at = "2099-06-02T00:00:00Z";
    let ns = ds_domain::graph::timestamp(at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let tls_scan = "batch-scan-00003";
    let references = json!([{"workload":7,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}]);
    let snapshot = pipe(
        &["lineage-snapshot", db, keys, domain, tls_scan],
        references.to_string().as_bytes(),
    );
    assert!(snapshot.status.success(), "{snapshot:?}");
    let attach = pipe(
        &["put-lineage", db, keys, domain, tls_scan],
        &snapshot.stdout,
    );
    assert!(attach.status.success(), "{attach:?}");
    let impact = query(&[
        "capture-format-impact",
        db,
        keys,
        domain,
        tls_scan,
        "certificate-der",
        "--scan",
        "batch-scan-00001",
        "--as-of",
        at,
    ]);
    assert_eq!(impact["result"]["captures"][0]["workloads"], json!([7]));
    assert_eq!(impact["result"]["captures"][1]["workloads"], json!([]));
    assert!(!impact.to_string().contains("CANARY"));

    decode(run(db, "conflict", &["--until", "1"], &plan), 2);
    // This scan has the expected name and candidate count, with a different saved scope.
    assert!(cli(&[
        "capture-formats",
        db,
        keys,
        domain,
        "conflict-scan-00002",
        "standalone",
        "--",
        child,
    ])
    .status
    .success());
    let conflicting = decode(run(db, "conflict", &[], &plan), 2);
    assert_eq!(conflicting["status"], "capture_refused");
    assert_eq!(conflicting["refused_partition"], 2);
    assert_eq!(
        conflicting["capture_failure"],
        json!({"kind":"scope_conflict"})
    );
    let receipts = conflicting["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["reused_without_source_access"], true);

    assert!(cli(&[
        "scan",
        "--save",
        db,
        keys,
        domain,
        "reserved-scan-00001",
        child
    ])
    .status
    .success());
    refuse(run(db, "reserved", &[], &plan));

    assert!(cli(&["copy", db, keys, domain, copy, keys])
        .status
        .success());
    refuse(run(copy, "batch", &[], &reordered));
    let copied = decode(run(copy, "batch", &[], &plan), 0);
    assert!(copied["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|receipt| receipt["reused"] == true && receipt["recorded_observations"] == 0));
    fs::rename(&source, fixture.0.join("relocated-synthetic-source")).unwrap();
    let relocated = decode(run(copy, "batch", &[], &plan), 0);
    assert_eq!(
        relocated["format_coverage_through"],
        copied["format_coverage_through"]
    );
    assert!(relocated["receipts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|receipt| receipt["reused_without_source_access"] == true
            && receipt["format_coverage"]["observed"] == 1));
    query(&["verify", copy, keys, domain]);
}

#[test]
fn metadata_partition_capture_resumes_without_requesting_content() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let first = source.join("first-CANARY");
    let second = source.join("second-CANARY");
    for path in [&db_path, &source, &first, &second] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let unreadable = first.join("private-CANARY");
    fs::write(&unreadable, b"synthetic CANARY").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    fs::write(second.join("config-CANARY"), br#"{"token":"CANARY"}"#).unwrap();
    fs::write(source.join("exact-CANARY"), br#"{"token":"CANARY"}"#).unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = query(&["scan-partitions", "--", root]);
    assert_eq!(plan["partitions"].as_array().unwrap().len(), 3);
    let plan_bytes = serde_json::to_vec(&plan).unwrap();
    let run = |prefix, flags: &[&str]| {
        let mut args = vec!["capture-partitions", db, keys, domain, prefix];
        args.extend_from_slice(flags);
        pipe(&args, &plan_bytes)
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };

    let incompatible = run("metadata", &["--metadata-only", "--with-headers"]);
    assert_eq!(incompatible.status.code(), Some(1));
    assert!(!db_path.join("catalog.sqlite").exists());

    let paused = decode(run("metadata", &["--metadata-only", "--until", "1"]), 2);
    assert_eq!(paused["metadata_only"], true);
    assert_eq!(paused["status"], "partition_limit");
    assert_eq!(paused["format_coverage_through"], 0);
    let rows = paused["receipts"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["scan"], "metadata-scan-00001");
    assert_eq!(rows[0]["metadata_complete"], true);
    assert_eq!(rows[0]["format_coverage"]["awaiting_observation"], 1);
    assert_eq!(rows[0]["partial"], false);

    let incompatible = run("metadata", &[]);
    assert_eq!(incompatible.status.code(), Some(1));
    assert!(incompatible.stdout.is_empty());

    decode(run("wrong-scope", &["--metadata-only", "--until", "1"]), 2);
    assert!(cli(&[
        "scan",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "wrong-scope-scan-00002",
        "--",
        first.to_str().unwrap(),
    ])
    .status
    .success());
    let review = decode(run("wrong-scope", &["--metadata-only", "--review"]), 2);
    assert_eq!(review["pages"][0]["saved_partitions"], 1);
    assert_eq!(review["pages"][0]["conflicting_partitions"], json!([2]));
    assert_eq!(review["pages"][0]["missing_partitions"], json!([3]));
    let readiness = decode(
        run(
            "wrong-scope",
            &["--metadata-only", "--review", "--readiness-summary"],
        ),
        2,
    );
    assert_eq!(
        readiness["totals"]["partitions"],
        json!({"complete":1,"partial":0,"missing":1,"conflicts":1})
    );
    assert_eq!(readiness["totals"]["readiness"]["within_read_limit"], 1);
    let impact_flags = [
        "--metadata-only",
        "--impact-all",
        "--",
        "json-object",
        "--as-of",
        "2099-06-03T00:00:00Z",
    ];
    let impact = decode(run("wrong-scope", &impact_flags), 2);
    assert_eq!(impact["saved_partitions"], 1);
    assert_eq!(impact["pages"][0]["conflicting_partitions"], json!([2]));
    assert_eq!(impact["pages"][0]["missing_partitions"], json!([3]));
    assert_eq!(
        impact["pages"][0]["impact"]["captures_without_references"],
        1
    );
    let conflict = decode(run("wrong-scope", &["--metadata-only"]), 2);
    assert_eq!(conflict["status"], "capture_refused");
    let rows = conflict["receipts"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["reused_without_source_access"], true);

    fs::rename(&first, fixture.0.join("moved-first")).unwrap();
    let resumed = decode(run("metadata", &["--metadata-only"]), 0);
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["partial"], false);
    let rows = resumed["receipts"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["reused_without_source_access"], true);
    assert_eq!(rows[1]["reused"], false);
    for row in rows {
        assert_eq!(row["candidates"], 1);
        assert_eq!(row["observation_status"], "not_requested");
        assert_eq!(row["recorded_observations"], 0);
        assert_eq!(row["content_complete"], false);
        assert_eq!(row["format_coverage"]["awaiting_observation"], 1);
    }

    let entry = serde_json::to_string(&plan["partitions"][1]).unwrap();
    let observed = cli(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "metadata-scan-00002",
        "2099-06-02T00:00:00Z",
        "explicit-format-read",
        "--all",
        "--partition-json",
        &entry,
    ]);
    assert!(observed.status.success(), "{observed:?}");
    let last = "wrong-scope-scan-00003";
    let captured = cli(&[
        "capture-formats",
        db,
        keys,
        domain,
        last,
        "confirmed-file",
        "--partition-json",
        &plan["partitions"][2].to_string(),
    ]);
    assert!(captured.status.success(), "{captured:?}");
    let ns = ds_domain::graph::timestamp("2099-06-02T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declaration = json!([{"workload":7,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}]);
    let lineage = pipe(
        &["lineage-snapshot", db, keys, domain, last],
        declaration.to_string().as_bytes(),
    );
    assert!(lineage.status.success(), "{lineage:?}");
    let saved = pipe(&["put-lineage", db, keys, domain, last], &lineage.stdout);
    assert!(saved.status.success(), "{saved:?}");
    fs::rename(&source, fixture.0.join("moved-source")).unwrap();
    let impact = decode(run("wrong-scope", &impact_flags), 2);
    assert_eq!(impact["pages"][0]["conflicting_partitions"], json!([2]));
    assert_eq!(impact["pages"][0]["affected_partitions"], json!([3]));
    let replayed = decode(run("metadata", &["--metadata-only"]), 0);
    assert_eq!(replayed["format_coverage_through"], 2);
    let rows = replayed["receipts"].as_array().unwrap();
    assert!(rows
        .iter()
        .all(|row| row["reused_without_source_access"] == true));
    assert_eq!(rows[0]["format_coverage"]["awaiting_observation"], 1);
    assert_eq!(rows[1]["format_coverage"]["observed"], 1);
    assert_eq!(rows[1]["content_complete"], true);
    assert_eq!(rows[1]["recorded_observations"], 0);
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn interrupted_plan_archive_rolls_back_its_binding_and_plan() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let recovered = fixture.0.join("recovered");
    let small = fixture.0.join("small");
    let large = fixture.0.join("large");
    for path in [&catalog, &recovered, &small, &large] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::File::create_new(small.join("fixture.crt")).unwrap();
    for group in 0..16 {
        let directory = large.join(format!("public-{group:02}"));
        fs::create_dir(&directory).unwrap();
        for file in 0..96 {
            fs::File::create_new(
                directory.join(format!("fixture-{file:03}-{}.crt", "x".repeat(160))),
            )
            .unwrap();
        }
    }
    let [db, keys, restored, small, large] =
        [&catalog, &keys_path, &recovered, &small, &large].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let plan = |root, depth| {
        let output = cli(&[
            "scan-partitions",
            "--split-depth",
            depth,
            "--page-size",
            "2",
            "--",
            root,
        ]);
        assert!(output.status.success(), "{output:?}");
        output.stdout
    };
    let small_plan = plan(small, "1");
    let large_plan = plan(large, "2");
    assert!(large_plan.len() > 256 * 1024);
    let committed = [
        "capture-partitions",
        db,
        keys,
        domain,
        "committed",
        "--metadata-only",
        "--plan-stream",
        "--archive-plan",
    ];
    let saved = pipe(&committed, &small_plan);
    assert!(saved.status.success(), "{saved:?}");
    let review = |dir| {
        cli(&[
            "capture-partitions",
            dir,
            keys,
            domain,
            "committed",
            "--metadata-only",
            "--plan-stream",
            "--archived-plan",
            "--review",
        ])
    };
    let expected = review(db);
    assert!(expected.status.success(), "{expected:?}");

    let catalog_file = catalog.join("catalog.sqlite");
    let journal = catalog.join("catalog.sqlite-journal");
    let before = fs::read(&catalog_file).unwrap();
    let cap = before.len() as libc::rlim_t + 8 * 1024;
    let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    command
        .args([
            "capture-partitions",
            db,
            keys,
            domain,
            "interrupted",
            "--metadata-only",
            "--plan-stream",
            "--archive-plan",
            "--until-partition",
            "1",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the child changes only its own signal disposition and file-size limit.
    unsafe {
        command.pre_exec(move || {
            let limit = libc::rlimit {
                rlim_cur: cap,
                rlim_max: cap,
            };
            if libc::signal(libc::SIGXFSZ, libc::SIG_DFL) == libc::SIG_ERR
                || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    child.stdin.take().unwrap().write_all(&large_plan).unwrap();
    let interrupted = child.wait_with_output().unwrap();
    assert_eq!(interrupted.status.code(), Some(1), "{interrupted:?}");
    assert!(interrupted.stdout.is_empty());
    let abandoned_catalog = fs::read(&catalog_file).unwrap();
    let abandoned_journal = fs::read(&journal).unwrap();
    assert_ne!(abandoned_catalog, before);
    assert!(!abandoned_journal.is_empty());
    assert!(!cli(&["verify", db, keys, domain]).status.success());

    let recovery = cli(&["recover-catalog", db, keys, domain, restored]);
    assert!(recovery.status.success(), "{recovery:?}");
    assert_eq!(fs::read(&catalog_file).unwrap(), abandoned_catalog);
    assert_eq!(fs::read(&journal).unwrap(), abandoned_journal);
    let reopened = review(restored);
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(reopened.stdout, expected.stdout);
    let missing = cli(&[
        "capture-partitions",
        restored,
        keys,
        domain,
        "interrupted",
        "--metadata-only",
        "--plan-stream",
        "--archived-plan",
        "--review",
    ]);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    let replacement = pipe(
        &[
            "capture-partitions",
            restored,
            keys,
            domain,
            "interrupted",
            "--metadata-only",
            "--plan-stream",
            "--archive-plan",
        ],
        &small_plan,
    );
    assert!(replacement.status.success(), "{replacement:?}");
    assert!(cli(&["verify", restored, keys, domain]).status.success());
}

#[test]
fn metadata_plan_archives_resume_without_a_path_bearing_input_file() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let copy = fixture.0.join("copy");
    let source = fixture.0.join("source");
    for path in [&catalog, &copy, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for name in ["a-CANARY", "b-CANARY", "c-CANARY"] {
        fs::create_dir(source.join(name)).unwrap();
        fs::File::create_new(source.join(name).join("fixture.crt")).unwrap();
    }
    let [db, keys, root, copied] =
        [&catalog, &keys_path, &source, &copy].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let plan = cli(&["scan-partitions", "--page-size", "2", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |db, flags: &[&str], input: Option<&[u8]>| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            "batch",
            "--metadata-only",
        ];
        args.extend_from_slice(flags);
        match input {
            Some(bytes) => pipe(&args, bytes),
            None => cli(&args),
        }
    };
    let decode = |output: Output, expected| -> Value {
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let first = ["--plan-stream", "--until-partition", "1"];
    let saved = decode(run(db, &first, Some(&plan.stdout)), 2);
    assert_eq!(saved["resume_partition"], 2);
    let unavailable = run(db, &["--plan-stream", "--archived-plan", "--review"], None);
    assert_eq!(unavailable.status.code(), Some(1));
    let archive = ["--plan-stream", "--archive-plan", "--until-partition", "1"];
    fs::rename(source.join("a-CANARY"), fixture.0.join("moved-a")).unwrap();
    for _ in 0..2 {
        let archived = decode(run(db, &archive, Some(&plan.stdout)), 2);
        assert_eq!(archived["pages"][0]["reused_without_source_access"], 1);
    }
    for flags in [
        &["--archived-plan", "--review"][..],
        &[
            "--plan-stream",
            "--archived-plan",
            "--profile-registry",
            "2",
        ],
        &["--plan-stream", "--archive-plan", "--archived-plan"],
        &["--plan-stream", "--archive-plan", "--review"],
    ] {
        let refused = run(db, flags, None);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    }
    let tail = decode(
        run(
            db,
            &["--plan-stream", "--archived-plan", "--from-partition", "2"],
            None,
        ),
        2,
    );
    assert_eq!(tail["saved_partitions"], 2);
    assert_eq!(tail["partition_window"], json!({"first":2,"last":3}));
    fs::rename(&source, fixture.0.join("moved-source")).unwrap();
    assert!(cli(&["copy", db, keys, domain, copied, keys])
        .status
        .success());
    for dir in [db, copied] {
        let catalog_path = std::path::Path::new(dir).join("catalog.sqlite");
        let before = fs::read(&catalog_path).unwrap();
        assert!(!before.starts_with(b"SQLite format 3"));
        let encoded_root = ds_domain::path_hex(root.as_bytes());
        assert!(!before
            .windows(encoded_root.len())
            .any(|window| window == encoded_root.as_bytes()));
        let reviewed = decode(
            run(
                dir,
                &[
                    "--plan-stream",
                    "--archived-plan",
                    "--review",
                    "--metadata-details",
                ],
                None,
            ),
            0,
        );
        assert_eq!(reviewed["saved_partitions"], 3);
        assert_eq!(reviewed["saved_candidates"], 3);
        assert!(cli(&["verify", dir, keys, domain]).status.success());
        assert_eq!(fs::read(catalog_path).unwrap(), before);
    }
}

#[test]
fn metadata_partitions_resume_at_exact_positions_across_pages() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    for (name, count) in [("a", 1), ("b", 2), ("c", 3), ("d", 4), ("e", 5)] {
        let directory = source.join(format!("{name}-CANARY"));
        fs::create_dir_all(&directory).unwrap();
        for file in 0..count {
            fs::File::create_new(directory.join(format!("public-{file}.crt"))).unwrap();
        }
    }
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let stream = cli(&["scan-partitions", "--page-size", "2", "--", root]);
    let single = cli(&["scan-partitions", "--", root]);
    assert!(stream.status.success() && single.status.success());
    let run = |prefix, plan: &Output, flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            prefix,
            "--metadata-only",
        ];
        args.extend_from_slice(flags);
        pipe(&args, &plan.stdout)
    };
    let decode = |output: Output, expected| -> Value {
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let first = decode(
        run(
            "batch",
            &stream,
            &["--plan-stream", "--until-partition", "1"],
        ),
        2,
    );
    assert_eq!(first["resume_partition"], 2);
    assert_eq!(first["partition_window"], json!({"first":1,"last":1}));
    assert_eq!(first["pages"][0]["selected_metadata_complete"], true);
    assert_eq!(first["pages"][0]["metadata_complete"], false);
    fs::rename(source.join("a-CANARY"), fixture.0.join("moved-a")).unwrap();

    let middle_flags = [
        "--plan-stream",
        "--from-partition",
        "2",
        "--until-partition",
        "3",
    ];
    let middle = decode(run("batch", &stream, &middle_flags), 2);
    assert_eq!(middle["status"], "partition_limit");
    assert_eq!(middle["saved_partitions"], 2);
    assert_eq!(middle["resume_partition"], 4);
    assert_eq!(middle["pages"][0]["first_selected_partition"], 2);
    assert_eq!(middle["pages"][1]["first_selected_partition"], 3);
    assert_eq!(middle["pages"][1]["selected_partitions"], 1);
    assert_eq!(middle["pages"][1]["metadata_complete"], false);

    let mut changed_plan: Vec<Value> = stream
        .stdout
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect();
    let alternate = source.join("aa-CANARY");
    changed_plan[0]["partitions"][0]["targets_hex"][0] = json!(ds_domain::path_hex(
        alternate.as_os_str().as_encoded_bytes()
    ));
    let changed = Output {
        stdout: changed_plan
            .iter()
            .map(|plan| format!("{plan}\n"))
            .collect::<String>()
            .into_bytes(),
        ..stream.clone()
    };
    assert!(ds_discovery::partitions::Plan::decode_stream(&changed.stdout).is_some());
    assert_eq!(run("batch", &changed, &middle_flags).status.code(), Some(1));
    for flags in [
        &["--plan-stream", "--from-partition", "6"][..],
        &[
            "--plan-stream",
            "--from-partition",
            "4",
            "--until-partition",
            "3",
        ],
        &["--plan-stream", "--from-page", "2", "--from-partition", "3"],
        &["--plan-stream", "--review", "--from-partition", "3"],
    ] {
        assert_eq!(run("batch", &stream, flags).status.code(), Some(1));
    }

    fs::rename(source.join("c-CANARY"), fixture.0.join("moved-c")).unwrap();
    let tail = decode(
        run(
            "batch",
            &stream,
            &["--plan-stream", "--from-partition", "3"],
        ),
        2,
    );
    assert!(tail["resume_partition"].is_null());
    assert_eq!(tail["saved_partitions"], 3);
    assert_eq!(tail["pages"][0]["page"], 2);
    assert_eq!(tail["pages"][0]["reused_without_source_access"], 1);
    assert_eq!(tail["pages"][1]["first_selected_partition"], 5);
    let reviewed = decode(
        run(
            "batch",
            &stream,
            &["--plan-stream", "--review", "--metadata-details"],
        ),
        0,
    );
    assert_eq!(reviewed["saved_partitions"], 5);
    assert_eq!(reviewed["saved_candidates"], 15);

    let single_result = decode(
        run(
            "single",
            &single,
            &["--from-partition", "4", "--until-partition", "4"],
        ),
        2,
    );
    assert_eq!(single_result["selected_partitions"], 1);
    assert_eq!(single_result["resume_partition"], 5);
    assert_eq!(single_result["receipts"][0]["partition"], 4);
    assert_eq!(single_result["receipts"][0]["candidates"], 4);
    assert_eq!(single_result["receipts"][0]["scan"], "single-scan-00004");
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn metadata_partitions_reopen_in_the_explicit_catalog_domain() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let first = source.join("first-CANARY");
    let second = source.join("second-CANARY");
    for path in [&catalog, &source, &first, &second] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let specimen = first.join("config-CANARY");
    fs::write(&specimen, b"synthetic CANARY").unwrap();
    fs::set_permissions(&specimen, fs::Permissions::from_mode(0o000)).unwrap();
    fs::write(second.join("config"), b"synthetic").unwrap();
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    assert!(cli(&[
        "scan",
        "--summary",
        "--save",
        db,
        keys,
        domain,
        "initial",
        "--",
        root
    ])
    .status
    .success());
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let run = |domain, flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            domain,
            "batch",
            "--plan-stream",
        ];
        args.extend_from_slice(flags);
        pipe(&args, &plan.stdout)
    };
    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str(text).unwrap()
    };
    let paused = decode(
        run(
            domain,
            &[
                "--metadata-only",
                "--metadata-max-seconds",
                "30",
                "--until-page",
                "1",
            ],
        ),
        2,
    );
    assert_eq!(paused["saved_partitions"], 1);
    assert_eq!(paused["pages"][0]["metadata_complete"], true);
    assert_eq!(paused["pages"][0]["content_complete"], false);

    fs::rename(&first, fixture.0.join("moved-first")).unwrap();
    let resumed = decode(run(domain, &["--metadata-only"]), 0);
    assert_eq!(resumed["saved_partitions"], 2);
    assert_eq!(resumed["pages"][0]["reused_without_source_access"], 1);
    assert_eq!(resumed["pages"][1]["reused_without_source_access"], 0);
    let before = fs::read(catalog.join("catalog.sqlite")).unwrap();
    let review = decode(run(domain, &["--metadata-only", "--review"]), 0);
    assert_eq!(review["metadata_complete"], true);
    assert_eq!(review["content_complete"], false);
    for (selected, flags) in [
        ("domain.other", &["--metadata-only", "--review"][..]),
        (domain, &[]),
        (domain, &["--observe-pending"][..]),
    ] {
        let refused = run(selected, flags);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
    assert!(cli(&["verify", db, keys, domain]).status.success());
    assert_eq!(fs::read(catalog.join("catalog.sqlite")).unwrap(), before);
}

#[test]
fn metadata_review_reports_profile_counts_and_skip_reasons_at_the_pinned_scan_cutoff() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let first = source.join("a");
    let second = source.join("b");
    for path in [&catalog, &source, &first, &second] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for dir in [&first, &second] {
        fs::write(dir.join("file-CANARY.crt"), b"synthetic CANARY").unwrap();
    }
    let large = fs::File::options()
        .write(true)
        .open(second.join("file-CANARY.crt"))
        .unwrap();
    large
        .set_len(ds_domain::formats::MAX_FORMAT_INPUT_BYTES as u64 + 1)
        .unwrap();
    drop(large);
    fs::write(second.join("unprofiled-CANARY"), b"synthetic CANARY").unwrap();
    symlink("a", source.join("listing-CANARY")).unwrap();
    symlink("file-CANARY.crt", second.join("capture-CANARY")).unwrap();
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = cli(&["scan-partitions", "--page-size", "1", "--", root]);
    assert_eq!(plan.status.code(), Some(2), "{plan:?}");

    let run = |flags: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            "domain.local",
            "details",
            "--plan-stream",
            "--metadata-only",
        ];
        args.extend_from_slice(flags);
        pipe(&args, &plan.stdout)
    };
    let decode = |out: Output| {
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str::<Value>(text).unwrap()
    };
    let first_capture = decode(run(&["--until-page", "1", "--profile-registry", "5"]));
    assert_eq!(first_capture["saved_partitions"], 1);
    let early = decode(run(&["--review", "--metadata-details"]));
    let cutoff = early["scans_through"].as_i64().unwrap().to_string();
    assert_eq!(early["saved_candidates"], 1);
    assert_eq!(early["filename_profiles"], json!({"certificate":1}));
    assert_eq!(early["listing_skips"], json!({"symlink":1}));
    assert_eq!(early["metadata_gap_reasons"], json!({}));
    assert_eq!(early["pages"][1]["missing_partitions"], json!([2]));
    assert_eq!(early["pages"][1]["filename_profiles"], json!({}));
    let page_at = |cutoff: &str| {
        decode(run(&[
            "--review",
            "--metadata-page",
            "2",
            "--scans-through",
            cutoff,
        ]))
    };
    let missing = page_at(&cutoff);
    assert_eq!(missing["page"]["first_partition"], 2);
    assert_eq!(missing["partitions"], json!([{"status":"missing"}]));
    assert_eq!(missing["listing_skips"], json!({"symlink":1}));

    let captured = decode(run(&[]));
    assert_eq!(captured["saved_partitions"], 2);
    let ordinary = decode(run(&["--review"]));
    assert!(ordinary.get("metadata_gap_reasons").is_none());
    assert!(ordinary.get("filename_profiles").is_none());
    assert!(ordinary["pages"][0].get("filename_profiles").is_none());
    let detailed = decode(run(&["--review", "--metadata-details"]));
    assert_eq!(detailed["saved_candidates"], 3);
    assert_eq!(
        detailed["filename_profiles"],
        json!({"certificate":2,"unprofiled-file":1})
    );
    assert_eq!(
        detailed["pages"][0]["filename_profiles"],
        json!({"certificate":1})
    );
    assert_eq!(
        detailed["pages"][1]["filename_profiles"],
        json!({"certificate":1,"unprofiled-file":1})
    );
    assert_eq!(detailed["listing_skips"], json!({"symlink":1}));
    assert_eq!(
        detailed["metadata_gap_reasons"],
        json!({"symlink":{"partitions":1,"skipped":1}})
    );
    assert_eq!(
        detailed["pages"][0]["incomplete_metadata_details"],
        json!([])
    );
    assert_eq!(
        detailed["pages"][1]["incomplete_metadata_details"],
        json!([{"partition":2,"candidates":2,"skipped":{"symlink":1}}])
    );
    fs::rename(&source, fixture.0.join("moved")).unwrap();
    let before = fs::read(catalog.join("catalog.sqlite")).unwrap();
    let page = decode(run(&["--review", "--metadata-page", "2"]));
    assert_eq!(page["scans_through"], detailed["scans_through"]);
    assert_eq!(page["page"]["pages"], 2);
    assert_eq!(page["partitions"][0]["status"], "saved");
    assert_eq!(page["partitions"][0]["summary"]["unique_candidates"], 2);
    assert_eq!(
        page["partitions"][0]["summary"]["skipped"],
        json!({"symlink":1})
    );
    assert_eq!(page_at(&cutoff), missing);
    let readiness_at = |cutoff: &str| {
        decode(run(&[
            "--review",
            "--metadata-page",
            "2",
            "--readiness",
            "--profile",
            "certificate",
            "--scans-through",
            cutoff,
        ]))
    };
    let early_readiness = readiness_at(&cutoff);
    assert_eq!(
        early_readiness["readiness"],
        json!({"profile":"certificate","rows":[]})
    );
    assert_eq!(early_readiness["partitions"], missing["partitions"]);
    let current = page["scans_through"].as_i64().unwrap().to_string();
    assert_eq!(page["page"]["profile_registry_version"], 5);
    let ready = readiness_at(&current);
    assert_eq!(ready["schema_version"], 2);
    assert_eq!(ready["partitions"], page["partitions"]);
    let counts = json!({"within_read_limit":1,"above_read_limit":1,"untracked":0});
    assert_eq!(
        ready["readiness"],
        json!({"profile":"certificate","rows":[{
            "partition":2,
            "counts":counts,
            "profile_counts":{"within_read_limit":0,"above_read_limit":1,"untracked":0}
        }]})
    );
    let all = decode(run(&["--review", "--metadata-page", "2", "--readiness"]));
    assert_eq!(
        all["readiness"],
        json!({"rows":[{"partition":2,"counts":counts}]})
    );
    let summarize = |cutoff: &str| {
        decode(run(&[
            "--review",
            "--readiness-summary",
            "--profile",
            "certificate",
            "--scans-through",
            cutoff,
        ]))
    };
    let early_summary = summarize(&cutoff);
    assert_eq!(
        early_summary["totals"]["partitions"],
        json!({"complete":1,"partial":0,"missing":1,"conflicts":0})
    );
    assert_eq!(
        early_summary["totals"]["profile_readiness"],
        json!({"within_read_limit":1,"above_read_limit":0,"untracked":0})
    );
    let summary = summarize(&current);
    assert_eq!(summary["listing_skips"], detailed["listing_skips"]);
    assert_eq!(summary["pages"][1]["first_partition"], 2);
    assert_eq!(summary["pages"][1]["totals"]["readiness"], counts);
    assert_eq!(
        summary["pages"][1]["totals"]["profile_readiness"],
        ready["readiness"]["rows"][0]["profile_counts"],
    );
    assert_eq!(
        summary["totals"],
        json!({
            "partitions":{"complete":1,"partial":1,"missing":0,"conflicts":0},
            "readiness":{"within_read_limit":2,"above_read_limit":1,"untracked":0},
            "profile_readiness":{"within_read_limit":1,"above_read_limit":1,"untracked":0}
        })
    );
    let no_profile = decode(run(&["--review", "--readiness-summary"]));
    assert!(no_profile["totals"].get("profile_readiness").is_none());
    assert_eq!(
        no_profile["totals"]["readiness"],
        summary["totals"]["readiness"]
    );
    let empty = summarize("0");
    assert_eq!(empty["totals"]["partitions"]["missing"], 2);
    assert_eq!(empty["totals"]["readiness"]["within_read_limit"], 0);

    use ds_domain::coverage::partition_review::readiness_summary::Summary;
    let bytes = serde_json::to_vec(&summary).unwrap();
    let round_trip = Summary::decode(&bytes).unwrap().encode().unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&round_trip).unwrap(),
        summary
    );
    for (field, invalid) in [
        ("/scans_through", json!(0)),
        ("/pages/1/first_partition", json!(1)),
        ("/totals/readiness/untracked", json!(1)),
        (
            "/pages/1/totals/profile_readiness/above_read_limit",
            json!(2),
        ),
        ("/listing_skips/symlink", json!(0)),
        ("/pages", json!([])),
    ] {
        let mut changed = summary.clone();
        *changed.pointer_mut(field).unwrap() = invalid;
        assert!(
            Summary::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut unredacted = summary;
    unredacted["pages"][0]["path"] = json!("CANARY");
    assert!(Summary::decode(&serde_json::to_vec(&unredacted).unwrap()).is_none());

    let breakdown = |through| {
        decode(run(&[
            "--review",
            "--readiness-summary",
            "--all-profiles",
            "--scans-through",
            through,
        ]))
    };
    let detailed_profiles = breakdown(&current);
    let certificate = json!({"within_read_limit":1,"above_read_limit":1,"untracked":0});
    let small = json!({"within_read_limit":1,"above_read_limit":0,"untracked":0});
    let large = json!({"within_read_limit":0,"above_read_limit":1,"untracked":0});
    assert_eq!(detailed_profiles["schema_version"], 2);
    assert_eq!(detailed_profiles["totals"], no_profile["totals"]);
    assert_eq!(
        detailed_profiles["profiles"],
        json!({"certificate":certificate,"unprofiled-file":small})
    );
    assert_eq!(
        detailed_profiles["pages"][0]["profiles"],
        json!({"certificate":small})
    );
    assert_eq!(
        detailed_profiles["pages"][1]["profiles"],
        json!({"certificate":large,"unprofiled-file":small})
    );
    assert_eq!(breakdown(&cutoff)["profiles"], json!({"certificate":small}));
    assert_eq!(breakdown("0")["profiles"], json!({}));
    assert_eq!(breakdown("0")["pages"][1]["profiles"], json!({}));
    let encoded = serde_json::to_string(&detailed_profiles).unwrap();
    assert!(Summary::decode(encoded.as_bytes()).is_some());
    let duplicate = encoded.replacen(
        "\"certificate\":",
        &format!("\"certificate\":{certificate},\"certificate\":"),
        1,
    );
    assert!(Summary::decode(duplicate.as_bytes()).is_none());
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/profile", json!("certificate")),
        (
            "/profiles",
            json!({"certificate":certificate,"synthetic-canary":small}),
        ),
        ("/profiles/certificate", json!([1, 1, 0])),
        ("/profiles/certificate/within_read_limit", json!(0)),
        ("/pages/1/profiles", json!({"certificate":large})),
    ] {
        let mut changed = detailed_profiles.clone();
        *changed.pointer_mut(field).unwrap() = invalid;
        assert!(
            Summary::decode(&serde_json::to_vec(&changed).unwrap()).is_none(),
            "{field}"
        );
    }

    use ds_domain::coverage::partition_review::Snapshot;
    assert!(Snapshot::decode(&serde_json::to_vec(&ready).unwrap()).is_some());
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/readiness/rows/0/partition", json!(1)),
        ("/readiness/rows/0/counts/untracked", json!(1)),
        (
            "/readiness/rows/0/profile_counts/above_read_limit",
            json!(2),
        ),
        ("/readiness/rows", json!([])),
    ] {
        let mut changed = ready.clone();
        *changed.pointer_mut(field).unwrap() = invalid;
        assert!(Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    assert_eq!(fs::read(catalog.join("catalog.sqlite")).unwrap(), before);
    assert_eq!(decode(run(&["--review", "--metadata-details"])), detailed);
    assert_eq!(
        decode(run(&[
            "--review",
            "--metadata-details",
            "--scans-through",
            &cutoff
        ])),
        early
    );
    let refused = run(&["--metadata-details"]);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty());
    for flags in [
        ["--review", "--metadata-page", "3"],
        ["--metadata-details", "--metadata-page", "2"],
    ] {
        let refused = run(&flags);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
    for flags in [
        &["--review", "--readiness"][..],
        &["--review", "--all-profiles"],
        &["--readiness-summary"],
        &[
            "--review",
            "--readiness-summary",
            "--all-profiles",
            "--profile",
            "certificate",
        ],
        &["--review", "--readiness-summary", "--metadata-details"],
        &["--review", "--readiness-summary", "--metadata-page", "2"],
        &[
            "--review",
            "--metadata-page",
            "2",
            "--profile",
            "certificate",
        ],
    ] {
        let refused = run(flags);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
}

#[test]
fn metadata_readiness_lists_saved_occurrences_at_an_exclusive_cursor() {
    use ds_domain::coverage::partition_review::Snapshot;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let oversized = fs::File::create(source.join("00-CANARY.crt")).unwrap();
    oversized
        .set_len(ds_domain::formats::MAX_FORMAT_INPUT_BYTES as u64 + 1)
        .unwrap();
    drop(oversized);
    for index in 1..=67 {
        fs::write(source.join(format!("{index:02}-CANARY.crt")), b"synthetic").unwrap();
    }
    fs::hard_link(source.join("67-CANARY.crt"), source.join("68-CANARY.crt")).unwrap();
    fs::hard_link(
        source.join("67-CANARY.crt"),
        fixture.0.join("external-CANARY.crt"),
    )
    .unwrap();
    fs::write(source.join("69-unprofiled-CANARY"), b"synthetic").unwrap();
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    let plan = cli(&["scan-partitions", "--", root]);
    assert!(plan.status.success(), "{plan:?}");
    let base = [
        "capture-partitions",
        db,
        keys,
        "domain.local",
        "readable",
        "--metadata-only",
    ];
    let run = |extra: &[&str]| pipe(&[base.as_slice(), extra].concat(), &plan.stdout);
    assert!(run(&[]).status.success());
    let moved = fixture.0.join("moved");
    fs::rename(&source, &moved).unwrap();
    let before = fs::read(catalog.join("catalog.sqlite")).unwrap();
    let review = [
        "--review",
        "--metadata-page",
        "1",
        "--readiness",
        "--profile",
        "certificate",
        "--occurrences",
        "1",
        "--readiness-class",
        "within-read-limit",
    ];
    let decode = |out: Output| {
        assert!(out.status.success(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        assert!(Snapshot::decode(&out.stdout).is_some());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let first = decode(run(&review));
    assert_eq!(first["schema_version"], 4);
    assert_eq!(first["occurrences"]["version_reasons_recorded"], true);
    let tracking = json!({"tracked":68,"untracked":{"multiple_hard_links":2}});
    assert_eq!(
        first["partitions"][0]["summary"]["version_tracking"],
        tracking
    );
    let archived = run(&["--review", "--metadata-details"]);
    assert!(archived.status.success(), "{archived:?}");
    let archived: Value = serde_json::from_slice(&archived.stdout).unwrap();
    assert_eq!(
        archived["version_tracking"],
        json!({"captures":1,"tracked":68,"untracked":{"multiple_hard_links":2}})
    );
    let mut conflicting = first.clone();
    conflicting["partitions"][0]["summary"]["version_tracking"] =
        json!({"tracked":69,"untracked":{"multiple_hard_links":1}});
    assert!(Snapshot::decode(&serde_json::to_vec(&conflicting).unwrap()).is_none());
    assert_eq!(first["occurrences"]["matching_occurrences"], 66);
    assert_eq!(first["occurrences"]["matches_before"], 0);
    assert_eq!(first["occurrences"]["next_after"], 64);
    assert_eq!(first["occurrences"]["items"].as_array().unwrap().len(), 64);
    assert_eq!(
        first["occurrences"]["items"][0],
        json!({"ordinal":1, "profile":"certificate", "readiness":"within-read-limit"})
    );
    let cutoff = first["scans_through"].as_i64().unwrap().to_string();
    let next = decode(run(&[
        review.as_slice(),
        &["--after", "64", "--scans-through", &cutoff],
    ]
    .concat()));
    assert_eq!(next["occurrences"]["matches_before"], 64);
    assert_eq!(next["occurrences"]["matching_occurrences"], 66);
    assert!(next["occurrences"]["next_after"].is_null());
    assert_eq!(
        next["occurrences"]["items"],
        json!([
            {"ordinal":65, "profile":"certificate", "readiness":"within-read-limit"},
            {"ordinal":66, "profile":"certificate", "readiness":"within-read-limit"}
        ])
    );
    for (class, ordinals) in [("above-read-limit", vec![0]), ("untracked", vec![67, 68])] {
        let page = decode(run(&[&review[..review.len() - 1], &[class]].concat()));
        let observed: Vec<_> = page["occurrences"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["ordinal"].as_u64().unwrap())
            .collect();
        assert_eq!(observed, ordinals);
        if class == "untracked" {
            assert_eq!(page["schema_version"], 5);
            let items = page["occurrences"]["items"].as_array().unwrap();
            assert!(items
                .iter()
                .all(|item| item["untracked_reason"] == "multiple_hard_links"));
            assert!(items
                .iter()
                .all(|item| item["hard_link_group"]
                    == json!({"first_ordinal":67,"observed_members":2})));
            for value in [Value::Null, json!("verification_interrupted")] {
                let mut changed = page.clone();
                changed["occurrences"]["items"][0]["untracked_reason"] = value;
                assert!(Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
            }
            for value in [
                Value::Null,
                json!({"first_ordinal":68,"observed_members":2}),
                json!({"first_ordinal":67,"observed_members":3}),
            ] {
                let mut changed = page.clone();
                changed["occurrences"]["items"][0]["hard_link_group"] = value;
                assert!(Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
            }
        }
    }
    let mut legacy = first.clone();
    legacy["schema_version"] = json!(3);
    legacy["occurrences"]
        .as_object_mut()
        .unwrap()
        .remove("version_reasons_recorded");
    assert!(Snapshot::decode(&serde_json::to_vec(&legacy).unwrap()).is_some());
    legacy["occurrences"]["items"][0]["untracked_reason"] = json!("multiple_hard_links");
    assert!(Snapshot::decode(&serde_json::to_vec(&legacy).unwrap()).is_none());
    for flags in [
        [review.as_slice(), &["--after", "64"]].concat(),
        [review.as_slice(), &["--scans-through", "0"]].concat(),
        [&review[..7], &["2"]].concat(),
    ] {
        let refused = run(&flags);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
    for (pointer, invalid) in [
        ("/occurrences/matching_occurrences", json!(68)),
        ("/occurrences/items/0/ordinal", json!(64)),
        ("/occurrences/items/0/readiness", json!("untracked")),
        ("/occurrences/next_after", json!(1)),
    ] {
        let mut changed = first.clone();
        *changed.pointer_mut(pointer).unwrap() = invalid;
        assert!(Snapshot::decode(&serde_json::to_vec(&changed).unwrap()).is_none());
    }
    let selected = [
        review.as_slice(),
        &["--locate", "--after", "64", "--scans-through", &cutoff],
    ]
    .concat();
    let refused = run(&selected);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stdout.is_empty());
    let locate = |args: &[&str], code| {
        let out = terminal(&[base.as_slice(), args].concat(), &plan.stdout);
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let missing = locate(&selected, 2);
    assert_eq!(missing["occurrences"], next["occurrences"]);
    assert_eq!(
        missing["items"],
        json!([
            {"occurrence":"occ.00065","status":"unresolved"},
            {"occurrence":"occ.00066","status":"unresolved"}
        ])
    );
    fs::rename(&moved, &source).unwrap();
    let matched = locate(&selected, 0);
    assert_eq!(matched["occurrences"], next["occurrences"]);
    assert_eq!(matched["scans_through"], first["scans_through"]);
    assert_eq!(matched["items"][0]["status"], "matched");
    assert_eq!(
        matched["items"][0]["path"],
        source.join("65-CANARY.crt").to_str().unwrap()
    );
    assert_eq!(matched["items"][1]["status"], "matched");
    let edited = source.join("66-CANARY.crt");
    fs::write(&edited, b"changed synthetic file").unwrap();
    let changed = locate(&selected, 2);
    assert_eq!(changed["items"][0], matched["items"][0]);
    assert_eq!(
        changed["items"][1],
        json!({"occurrence":"occ.00066","status":"unresolved"})
    );
    let with_location = locate(
        &[selected.as_slice(), &["--include-location-only"]].concat(),
        2,
    );
    assert_eq!(with_location["occurrences"], next["occurrences"]);
    assert_eq!(
        with_location["items"][1],
        json!({"occurrence":"occ.00066","status":"location_only","location_path":edited.to_str().unwrap()})
    );
    let untracked = locate(
        &[&review[..review.len() - 1], &["untracked", "--locate"]].concat(),
        2,
    );
    assert!(untracked["metadata_complete"].is_null());
    assert_eq!(
        untracked["items"],
        json!([
            {"occurrence":"occ.00067","status":"untracked"},
            {"occurrence":"occ.00068","status":"untracked"}
        ])
    );
    let empty = locate(
        &[
            "--review",
            "--metadata-page",
            "1",
            "--readiness",
            "--profile",
            "ssh-private",
            "--occurrences",
            "1",
            "--locate",
        ],
        0,
    );
    assert_eq!(empty["occurrences"]["matching_occurrences"], 0);
    assert_eq!(empty["items"], json!([]));
    assert!(empty["metadata_complete"].is_null());
    assert_eq!(fs::read(catalog.join("catalog.sqlite")).unwrap(), before);
}

#[test]
fn locator_matches_local_metadata_and_accepts_a_private_partition_entry() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let sample = source.join("certificate.pem");
    fs::write(&sample, b"synthetic-private-value-CANARY").unwrap();
    fs::set_permissions(&sample, fs::Permissions::from_mode(0o000)).unwrap();
    let [db, keys, root, path] =
        [&catalog, &keys_path, &source, &sample].map(|p| p.to_str().unwrap());
    let domain = "domain.local";
    let plan = query(&["scan-partitions", "--", root]);
    let saved = pipe(
        &[
            "capture-partitions",
            db,
            keys,
            domain,
            "local",
            "--metadata-only",
        ],
        &serde_json::to_vec(&plan).unwrap(),
    );
    assert!(saved.status.success(), "{saved:?}");
    let entry = serde_json::to_vec(&plan["partitions"][0]).unwrap();
    let lookup = [
        "locate-occurrences",
        db,
        keys,
        domain,
        "local-scan-00001",
        "occ.00000",
    ];
    let stdin_lookup = [&lookup[..], &["--partition-stdin"]].concat();
    let direct = [&lookup[..], &["--files", "--", path]].concat();

    let decode = |out: Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("synthetic-private-value-CANARY"));
        serde_json::from_str(text).unwrap()
    };
    let before = fs::read(catalog.join("catalog.sqlite")).unwrap();
    let matched = decode(terminal(&direct, b""), 0);
    assert_eq!(
        matched["items"][0],
        json!({"occurrence":"occ.00000", "status":"matched", "path":path})
    );
    assert_eq!(decode(terminal(&stdin_lookup, &entry), 0), matched);
    for refusal in [
        pipe(&stdin_lookup, &entry),
        terminal(&[&lookup[..], &["--", root]].concat(), b""),
        terminal(
            &[
                &lookup[..5],
                &["--evidence", "json-object", "--partition-stdin"],
            ]
            .concat(),
            &entry,
        ),
        terminal(&stdin_lookup, b"{}"),
    ] {
        assert_eq!(refusal.status.code(), Some(1), "{refusal:?}");
        assert!(refusal.stdout.is_empty());
    }

    fs::set_permissions(&sample, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&sample, b"changed-private-value-CANARY").unwrap();
    let changed = decode(terminal(&stdin_lookup, &entry), 2);
    assert_eq!(
        changed["items"][0],
        json!({"occurrence":"occ.00000", "status":"unresolved"})
    );
    let fallback = [
        &lookup[..],
        &["--include-location-only", "--partition-stdin"],
    ]
    .concat();
    let located = decode(terminal(&fallback, &entry), 2);
    assert_eq!(
        located["items"][0],
        json!({"occurrence":"occ.00000", "status":"location_only", "location_path":path})
    );
    assert_eq!(fs::read(catalog.join("catalog.sqlite")).unwrap(), before);
}

#[test]
fn partition_capture_catalogs_age_envelopes_independently_of_the_filename() {
    use ds_domain::formats::MAX_FORMAT_INPUT_BYTES;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source-CANARY");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let mut binary = b"age-encryption.org/v1\n-> example/CANARY\nYQ\n\
        --- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        .to_vec();
    binary.extend_from_slice(&[0; 32]);
    let write_armor = |name: &str, body: &[u8]| {
        let mut file = fs::File::create(source_path.join(name)).unwrap();
        file.write_all(b"-----BEGIN AGE ENCRYPTED FILE-----\n")
            .unwrap();
        for line in data_encoding::BASE64.encode(body).as_bytes().chunks(64) {
            file.write_all(line).unwrap();
            file.write_all(b"\n").unwrap();
        }
        file.write_all(b"-----END AGE ENCRYPTED FILE-----\n")
            .unwrap();
    };
    fs::write(source_path.join("binary"), &binary).unwrap();
    write_armor("armored", &binary);
    binary.resize(MAX_FORMAT_INPUT_BYTES, 0);
    write_armor("large", &binary);
    write_armor("false-positive.age", b"CANARY with no age framing");

    let [db, keys, source] =
        [&db_path, &keys_path, &source_path].map(|path| path.to_str().unwrap());
    let plan = query(&["scan-partitions", "--", source]);
    let plan = serde_json::to_vec(&plan).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            "domain.synthetic",
            "age",
            "--with-headers",
        ];
        args.extend_from_slice(extra);
        let result = pipe(&args, &plan);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(result.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&result.stdout).contains("CANARY"));
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    let receipt = run(&[]);
    assert_eq!(receipt["receipts"][0]["recorded_observations"], 4);
    assert_eq!(receipt["receipts"][0]["prefix_observed"], 1);

    fs::rename(&source_path, fixture.0.join("moved-source")).unwrap();
    for (label, occurrences, prefixes) in [("age-header", 1, 0), ("age-armor", 2, 1)] {
        let report = run(&["--evidence-all", "--", label]);
        assert_eq!(report["matching_occurrences"], occurrences);
        assert_eq!(
            report["pages"][0]["matches"],
            json!([{"partition": 1, "occurrences": occurrences, "prefixes": prefixes}])
        );
    }
}

#[test]
fn partition_capture_catalogs_ansible_vault_envelopes_without_exposing_labels() {
    use ds_domain::formats::MAX_FORMAT_INPUT_BYTES;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    let header = "$ANSIBLE_VAULT;1.2;AES256;https://user:CANARY@example.invalid\n";
    let line = format!("{}\n", "a".repeat(80));
    fs::write(
        source_path.join("whole"),
        format!("{header}{}", line.repeat(5)),
    )
    .unwrap();
    fs::write(
        source_path.join("large"),
        format!(
            "{header}{}",
            line.repeat(MAX_FORMAT_INPUT_BYTES / line.len() + 1)
        ),
    )
    .unwrap();
    fs::write(source_path.join("marker-only.vault"), header).unwrap();

    let [db, keys, source] =
        [&db_path, &keys_path, &source_path].map(|path| path.to_str().unwrap());
    let plan = serde_json::to_vec(&query(&["scan-partitions", "--", source])).unwrap();
    let run = |extra: &[&str]| {
        let mut args = vec![
            "capture-partitions",
            db,
            keys,
            "domain.synthetic",
            "vault",
            "--with-headers",
        ];
        args.extend_from_slice(extra);
        let result = pipe(&args, &plan);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(result.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&result.stdout).contains("CANARY"));
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    let receipt = run(&[]);
    assert_eq!(receipt["receipts"][0]["recorded_observations"], 3);
    assert_eq!(receipt["receipts"][0]["prefix_observed"], 1);

    fs::rename(&source_path, fixture.0.join("moved-source")).unwrap();
    let evidence = run(&["--evidence-all", "--", "ansible-vault-envelope"]);
    assert_eq!(evidence["matching_occurrences"], 2);
    assert_eq!(
        evidence["pages"][0]["matches"],
        json!([{"partition": 1, "occurrences": 2, "prefixes": 1}])
    );
    assert!(cli(&["verify", db, keys, "domain.synthetic"])
        .status
        .success());
}

#[test]
fn partition_survey_reopens_yaml_vault_matches_and_encrypted_gaps() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source-CANARY");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let sealed = format!(
        "password: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;https://user:CANARY@example.invalid\n  {}\n",
        "a".repeat(80),
    );
    fs::write(source_path.join("sealed"), &sealed).unwrap();
    fs::write(
        source_path.join("mixed"),
        format!("{sealed}api_token: CANARY\n"),
    )
    .unwrap();
    fs::write(source_path.join("ordinary"), b"ordinary: true\n").unwrap();
    let [db, keys, source] =
        [&db_path, &keys_path, &source_path].map(|path| path.to_str().unwrap());
    let plan = serde_json::to_vec(&query(&["scan-partitions", "--", source])).unwrap();
    let base = [
        "capture-partitions",
        db,
        keys,
        "domain.synthetic",
        "vault-yaml",
    ];
    let run = |flags: &[&str], expected| {
        let result = pipe(&[base.as_slice(), flags].concat(), &plan);
        assert_eq!(result.status.code(), Some(expected), "{result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let text = std::str::from_utf8(&result.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        serde_json::from_str::<Value>(text).unwrap()
    };
    run(&["--metadata-only"], 0);
    let receipt = run(&["--observe-pending"], 0);
    assert_eq!(receipt["receipts"][0]["recorded_observations"], 3);
    fs::rename(&source_path, fixture.0.join("moved")).unwrap();
    let matches = run(
        &[
            "--metadata-only",
            "--evidence-all",
            "--",
            "ansible-vault-yaml",
        ],
        0,
    );
    assert_eq!(matches["matching_occurrences"], 2);
    let report = run(&["--metadata-only", "--credential-survey-all"], 2);
    let field = &report["credential_survey"]["capture"][0];
    assert_eq!(field["label"], "potential-credential-field");
    assert_eq!(
        field["counts"],
        json!({"observed":1,"no_match":1,"unassessed":1})
    );
    assert_eq!(
        field["unassessed_reasons"],
        json!([{"reason":"encrypted_content","count":1}])
    );
    assert!(cli(&["verify", db, keys, "domain.synthetic"])
        .status
        .success());
}

#[test]
fn partition_capture_reports_excluded_files_and_header_only_coverage() {
    use ds_domain::formats::MAX_FORMAT_INPUT_BYTES;

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&db, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let large = source.join("large-CANARY");
    let mut file = fs::File::create(&large).unwrap();
    file.write_all(b"synthetic-large-input-CANARY").unwrap();
    file.set_len(MAX_FORMAT_INPUT_BYTES as u64 + 1).unwrap();
    drop(file);
    fs::write(source.join("small-CANARY"), br#"{"token":"value-CANARY"}"#).unwrap();

    let [db, keys, source] = [&db, &keys, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let plan = query(&["scan-partitions", "--", source]);
    let run = |prefix, flags: &[&str]| {
        let mut args = vec!["capture-partitions", db, keys, domain, prefix];
        args.extend_from_slice(flags);
        let result = pipe(&args, &serde_json::to_vec(&plan).unwrap());
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        assert!(!String::from_utf8_lossy(&result.stdout).contains("CANARY"));
        serde_json::from_slice::<Value>(&result.stdout).unwrap()
    };
    let whole = run("whole", &[]);
    let row = &whole["receipts"][0];
    assert_eq!(row["metadata_complete"], true);
    assert_eq!(row["content_complete"], false);
    assert_eq!(row["partial"], true);
    assert_eq!(
        row["format_coverage"],
        json!({
            "observed":1, "awaiting_observation":0, "above_read_limit":1, "untracked":0
        })
    );
    let first_cutoff = whole["format_coverage_through"].as_i64().unwrap();
    let headers = run("headers", &["--with-headers"]);
    let row = &headers["receipts"][0];
    assert_eq!(row["recorded_observations"], 2);
    assert_eq!(row["content_complete"], false);
    assert_eq!(row["prefix_observed"], 1);
    assert_eq!(row["format_coverage"]["observed"], 2);
    assert_eq!(row["format_coverage"]["above_read_limit"], 0);
    let prefix = run(
        "headers",
        &["--with-headers", "--evidence-all", "--", "prefix-sample"],
    );
    assert_eq!(prefix["matching_occurrences"], 1);
    assert_eq!(prefix["pages"][0]["coverage"]["prefix_observed"], 1);
    let hits = prefix["pages"][0]["matches"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["prefixes"], 1);
    let gap_flags = ["--with-headers", "--read-gap-all", "--", "prefix-only"];
    let gaps = run("headers", &gap_flags);
    assert_eq!(gaps["matching_occurrences"], 1);
    assert_eq!(gaps["matching_partitions"], 1);
    assert_eq!(gaps["coverage"]["prefix_observed"], 1);
    assert_eq!(gaps["pages"][0]["matches"][0]["prefix_observed"], 1);
    let locate_prefix = terminal(
        &[
            "capture-partitions",
            db,
            keys,
            domain,
            "headers",
            "--with-headers",
            "--locate-read-gap-partition",
            "1",
            "--",
            "prefix-only",
        ],
        &serde_json::to_vec(&plan).unwrap(),
    );
    assert!(locate_prefix.status.success(), "{locate_prefix:?}");
    let located: Value = serde_json::from_slice(&locate_prefix.stdout).unwrap();
    assert_eq!(located["items"][0]["path"], large.to_str().unwrap());
    assert_eq!(located["items"][0]["gap"], "prefix_only");
    assert_eq!(located["items"][0]["prefix_only"], true);
    assert!(located["items"][0]["observation_sequence"].is_number());

    assert!(
        cli(&["scan", "--save", db, keys, domain, "metadata", source])
            .status
            .success()
    );
    // At the earlier cutoff the header capture has no committed observations.
    let cutoff = first_cutoff.to_string();
    let coverage_args = [
        "capture-format-coverage",
        db,
        keys,
        domain,
        "headers-scan-00001",
        "--scan",
        "whole-scan-00001",
        "--scan",
        "metadata",
        "--through",
        &cutoff,
    ];
    let coverage = query(&coverage_args);
    assert_eq!(coverage["through"], first_cutoff);
    let [headers, whole, metadata] = std::array::from_fn(|index| &coverage["captures"][index]);
    assert_eq!(headers["coverage"]["observed"], 0);
    assert_eq!(headers["coverage"]["awaiting_observation"], 1);
    assert_eq!(headers["coverage"]["above_read_limit"], 1);
    assert_eq!(whole["coverage"]["observed"], 1);
    assert_eq!(metadata["coverage"]["untracked"], 2);
    let lookup = [
        "locate-occurrences",
        db,
        keys,
        domain,
        "metadata",
        "--read-gap",
        "file-version-unavailable",
    ];
    let untracked = terminal(&[&lookup[..], &["--", source]].concat(), b"");
    assert_eq!(untracked.status.code(), Some(2), "{untracked:?}");
    let untracked: Value = serde_json::from_slice(&untracked.stdout).unwrap();
    assert_eq!(untracked["metadata_complete"], Value::Null);
    assert_eq!(untracked["read_gaps"]["matching_occurrences"], 2);
    assert_eq!(untracked["items"][0]["status"], "untracked");
    assert_eq!(untracked["items"][0]["gap"], "file_version_unavailable");
    assert!(untracked["items"][0].get("path").is_none());
    let now = terminal(
        &[&lookup[..], &["--include-location-only", "--", source]].concat(),
        b"",
    );
    assert_eq!(now.status.code(), Some(2), "{now:?}");
    let now: Value = serde_json::from_slice(&now.stdout).unwrap();
    assert_eq!(now["items"][0]["status"], "location_only");
    assert_eq!(now["items"][0]["location_path"], large.to_str().unwrap());
    assert!(now["items"][0].get("path").is_none());
    let mixed = terminal(
        &[&lookup[..], &["--evidence", "json-object", "--", source]].concat(),
        b"",
    );
    assert_eq!(mixed.status.code(), Some(1), "{mixed:?}");
    assert!(mixed.stdout.is_empty());
    fs::rename(source, fixture.0.join("moved-synthetic-source")).unwrap();
    let scans_through = gaps["scans_through"].as_i64().unwrap().to_string();
    let replay_flags = [&["--scans-through", &scans_through][..], &gap_flags].concat();
    assert_eq!(run("headers", &replay_flags), gaps);
    let past = run(
        "headers",
        &[
            "--with-headers",
            "--read-gap-all",
            "--",
            "above-read-limit",
            "--through",
            &cutoff,
        ],
    );
    assert_eq!(past["matching_occurrences"], 1);
    assert_eq!(
        past["pages"][0]["matches"][0]["coverage"]["above_read_limit"],
        1
    );
    assert_eq!(query(&coverage_args), coverage);
    let args = [
        "capture-format-coverage",
        db,
        keys,
        domain,
        "headers-scan-00001",
        "--scan",
        "whole-scan-00001",
        "--snapshot",
    ];
    let portable = cli(&args);
    assert!(portable.status.success(), "{portable:?}");
    let text = std::str::from_utf8(&portable.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("headers-scan"));
    let snapshot =
        ds_domain::formats::occurrence_review::capture_coverage::Snapshot::decode(&portable.stdout)
            .unwrap();
    assert_eq!(snapshot.through(), 3);
    let [headers, whole] = snapshot.captures() else {
        panic!("expected two captures")
    };
    assert_eq!(headers.coverage.observed, 2);
    assert_eq!(headers.prefix_observed, 1);
    assert_eq!(whole.coverage.above_read_limit, 1);
    let redirected = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(args)
        .stdout(fs::File::create(fixture.0.join("refused-snapshot")).unwrap())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(redirected.code(), Some(1));
    assert_eq!(
        fs::metadata(fixture.0.join("refused-snapshot"))
            .unwrap()
            .len(),
        0
    );
    let duplicate = cli(&[
        "capture-format-coverage",
        db,
        keys,
        domain,
        "metadata",
        "--scan",
        "metadata",
    ]);
    assert_eq!(duplicate.status.code(), Some(1));
    assert!(duplicate.stdout.is_empty());
}

#[test]
fn nested_plan_captures_disjoint_frontier_and_intermediate_files_as_one_batch() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let branch = source.join("branch");
    let deep = branch.join("deep");
    for path in [&db_path, &source, &branch, &deep] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        if path != &db_path {
            fs::write(path.join("config-CANARY"), br#"{"token":"value-CANARY"}"#).unwrap();
        }
    }
    let outside = fixture.0.join("outside-CANARY");
    fs::write(&outside, "synthetic outside").unwrap();
    symlink(outside, branch.join("link-CANARY")).unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let args = ["scan-partitions", "--split-depth", "2", "--", root];
    let output = cli(&args);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(output.stdout, cli(&args).stdout);
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["schema_version"], 2);
    assert_eq!(plan["split"]["depth"], 2);
    assert_eq!(plan["visited"], 5);
    assert_eq!(plan["skipped"]["symlink"], 1);
    let selections = plan["partitions"].as_array().unwrap();
    let hex = |path: &std::path::Path| ds_domain::path_hex(path.as_os_str().as_encoded_bytes());
    assert_eq!(selections.len(), 3);
    assert_eq!(selections[0]["targets_hex"], json!([hex(&deep)]));
    assert_eq!(selections[0]["recursive"], true);
    assert_eq!(
        selections[1]["targets_hex"],
        json!([hex(&source.join("config-CANARY"))])
    );
    assert_eq!(
        selections[2]["targets_hex"],
        json!([hex(&branch.join("config-CANARY"))])
    );

    let run = |prefix, plan: &Value| {
        pipe(
            &["capture-partitions", db, keys, domain, prefix],
            &serde_json::to_vec(plan).unwrap(),
        )
    };
    let mut overlapping = plan.clone();
    overlapping["partitions"][0]["targets_hex"] = json!([hex(&branch)]);
    let mut outside_root = plan.clone();
    outside_root["partitions"][2]["targets_hex"] = json!([hex(&fixture.0.join("outside-CANARY"))]);
    for malformed in [overlapping, outside_root] {
        let output = run("nested", &malformed);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(output.stdout.is_empty());
        assert!(!db_path.join("catalog.sqlite").exists());
    }
    for reused in [false, true] {
        let output = run("nested", &plan);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(result["status"], "completed");
        assert_eq!(result["complete_directory_listing"], false);
        assert_eq!(result["format_coverage_through"], 3);
        let rows = result["receipts"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        for row in rows {
            assert_eq!(row["candidates"], 1);
            assert_eq!(row["format_coverage"]["observed"], 1);
            assert_eq!(row["reused"], reused);
        }
    }
}

#[test]
fn nested_planner_reports_when_the_batch_partition_limit_is_reached() {
    let fixture = Fixture::new();
    let branch = fixture.0.join("branch");
    fs::create_dir(&branch).unwrap();
    for index in 0..=ds_discovery::partitions::MAX_PLAN_PARTITIONS {
        fs::create_dir(branch.join(format!("dir-{index:04}"))).unwrap();
    }
    let output = cli(&[
        "scan-partitions",
        "--split-depth",
        "2",
        "--",
        fixture.0.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["stopped_by"], "partition_limit");
    assert_eq!(plan["complete_directory_listing"], false);
    let decoded = ds_discovery::partitions::Plan::decode(&output.stdout).unwrap();
    assert_eq!(
        decoded.entries().len(),
        ds_discovery::partitions::MAX_PLAN_PARTITIONS
    );
}

#[test]
fn wide_plan_pages_retain_the_frontier_and_resume_the_final_page() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    let branch = source.join("branch");
    for path in [&db_path, &source, &branch] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let size = ds_discovery::partitions::MAX_PLAN_PARTITIONS;
    for index in 0..=size {
        let directory = branch.join(format!("dir-{index:04}"));
        fs::create_dir(&directory).unwrap();
        if index == size {
            fs::write(
                directory.join("nested-CANARY"),
                br#"{"token":"nested-CANARY"}"#,
            )
            .unwrap();
        }
    }
    let file = source.join("exact-CANARY");
    fs::write(&file, br#"{"token":"exact-CANARY"}"#).unwrap();
    let [db, keys, root] = [&db_path, &keys_path, &source].map(|path| path.to_str().unwrap());
    let output = cli(&[
        "scan-partitions",
        "--split-depth",
        "2",
        "--page-size",
        &size.to_string(),
        "--",
        root,
    ]);
    assert!(output.status.success(), "{output:?}");
    let output = std::str::from_utf8(&output.stdout).unwrap();
    let pages: Vec<Value> = output
        .lines()
        .map(|line| {
            assert!(ds_discovery::partitions::Plan::decode(line.as_bytes()).is_some());
            serde_json::from_str(line).unwrap()
        })
        .collect();
    assert_eq!(pages.len(), 2);
    for (index, page) in pages.iter().enumerate() {
        assert_eq!(page["schema_version"], 3);
        assert_eq!(page["complete_directory_listing"], true);
        assert_eq!(
            page["page"],
            json!({"index":index + 1,"size":size,"total_partitions":size + 2})
        );
    }
    assert_eq!(pages[0]["partitions"].as_array().unwrap().len(), size);
    assert_eq!(pages[1]["partitions"].as_array().unwrap().len(), 2);
    let hex = |path: &std::path::Path| ds_domain::path_hex(path.as_os_str().as_encoded_bytes());
    let selections: Vec<_> = pages
        .iter()
        .flat_map(|page| page["partitions"].as_array().unwrap())
        .map(|item| item["targets_hex"][0].as_str().unwrap())
        .collect();
    let expected: Vec<_> = (0..=size)
        .map(|index| hex(&branch.join(format!("dir-{index:04}"))))
        .chain(std::iter::once(hex(&file)))
        .collect();
    assert_eq!(selections, expected);

    let summary = cli(&[
        "scan-partitions",
        "--summary",
        "--split-depth",
        "2",
        "--",
        root,
    ]);
    assert!(summary.status.success(), "{summary:?}");
    let summary_text = std::str::from_utf8(&summary.stdout).unwrap();
    assert!(!summary_text.contains("CANARY") && !summary_text.contains("targets_hex"));
    let summary: Value = serde_json::from_str(summary_text).unwrap();
    assert_eq!(summary["listing"]["complete"], true);
    assert_eq!(
        summary["partitions"],
        json!({"planned":size + 2,"complete":size + 2,"partial":0,"refused":0,"unvisited":0})
    );
    assert_eq!(summary["totals"]["candidate_paths"], 2);
    assert_eq!(summary["content_examined"], false);

    let run = |page: &Value| {
        pipe(
            &[
                "capture-partitions",
                db,
                keys,
                "domain.synthetic",
                "wide-page2",
            ],
            &serde_json::to_vec(page).unwrap(),
        )
    };
    let mut invalid = pages[1].clone();
    invalid["page"]["index"] = json!(3);
    let refused = run(&invalid);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert!(!db_path.join("catalog.sqlite").exists());
    for reused in [false, true] {
        let captured = run(&pages[1]);
        assert!(captured.status.success(), "{captured:?}");
        assert!(!String::from_utf8_lossy(&captured.stdout).contains("CANARY"));
        let receipt: Value = serde_json::from_slice(&captured.stdout).unwrap();
        assert_eq!(receipt["plan_page"], pages[1]["page"]);
        assert_eq!(receipt["format_coverage_through"], 2);
        for row in receipt["receipts"].as_array().unwrap() {
            assert_eq!(row["format_coverage"]["observed"], 1);
            assert_eq!(row["reused_without_source_access"], reused);
        }
    }
    for reused in [false, true] {
        let captured = pipe(
            &[
                "capture-partitions",
                db,
                keys,
                "domain.synthetic",
                "wide-metadata",
                "--metadata-only",
            ],
            &serde_json::to_vec(&pages[1]).unwrap(),
        );
        assert!(captured.status.success(), "{captured:?}");
        let receipt: Value = serde_json::from_slice(&captured.stdout).unwrap();
        assert_eq!(receipt["plan_page"], pages[1]["page"]);
        assert_eq!(receipt["partial"], false);
        assert_eq!(receipt["format_coverage_through"], 2);
        for row in receipt["receipts"].as_array().unwrap() {
            assert_eq!(row["format_coverage"]["awaiting_observation"], 1);
            assert_eq!(row["observation_status"], "not_requested");
            assert_eq!(row["reused_without_source_access"], reused);
        }
    }
}

#[test]
fn partition_summary_keeps_separate_listing_and_scan_coverage() {
    let fixture = Fixture::new();
    let root = fixture.0.join("root-CANARY");
    let large = root.join("large");
    let small = root.join("small");
    fs::create_dir_all(&large).unwrap();
    fs::create_dir(&small).unwrap();
    for path in [
        large.join("large-one"),
        large.join("large-two"),
        small.join("small-file"),
        root.join("direct-file"),
    ] {
        fs::write(path, "content-CANARY").unwrap();
    }
    std::os::unix::fs::symlink(&fixture.0, root.join("outside-link")).unwrap();
    let output = cli(&[
        "scan-partitions",
        "--summary",
        "--partition-max-entries",
        "2",
        "--",
        root.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stderr.is_empty());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
    let summary: Value = serde_json::from_str(text).unwrap();
    assert_eq!(summary["mode"], "partition_metadata_summary");
    assert_eq!(summary["listing"]["visited"], 4);
    assert_eq!(summary["listing"]["complete"], false);
    assert_eq!(summary["listing"]["skipped"], json!({"symlink":1}));
    assert_eq!(
        summary["partitions"],
        json!({"planned":3,"complete":2,"partial":1,"refused":0,"unvisited":0})
    );
    assert_eq!(summary["totals"]["visited"], 5);
    assert_eq!(summary["totals"]["candidate_paths"], 3);
    assert_eq!(summary["totals"]["unprofiled_candidates"], 3);
    assert_eq!(summary["totals"]["skipped"], json!({"budget_exhausted":1}));
    assert_eq!(summary["complete_within_requested_scope"], false);
    assert_eq!(summary["content_examined"], false);
}

#[test]
fn partition_symlink_profiles_match_the_retained_coverage_phases() {
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let root = fixture.0.join("root-CANARY");
    let replaced = root.join("replaced");
    let retained = root.join("retained");
    fs::create_dir_all(&replaced).unwrap();
    fs::create_dir_all(&retained).unwrap();
    symlink("target-CANARY", root.join("link-CANARY.crt")).unwrap();
    symlink("target-CANARY", retained.join(".env")).unwrap();
    symlink("target-CANARY", retained.join("unmatched-CANARY")).unwrap();
    for ordinal in 0..6 {
        symlink(
            "target-CANARY",
            replaced.join(format!("link-CANARY-{ordinal}.pem")),
        )
        .unwrap();
    }

    let scan = |listing_limit, profiles| {
        let mut args = vec![
            "scan-partitions",
            "--summary",
            "--refine-entry-limits",
            "--partition-max-entries",
            "3",
            "--max-entries",
            listing_limit,
        ];
        if profiles {
            args.push("--symlink-profiles");
        }
        args.extend(["--", root.to_str().unwrap()]);
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty());
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        assert!(
            ds_domain::coverage::partition_summary::TreeSummary::decode(&output.stdout).is_some()
        );
        serde_json::from_str::<Value>(text).unwrap()
    };

    let mut expanded = scan("100", true);
    let breakdown = expanded
        .as_object_mut()
        .unwrap()
        .remove("symlink_profiles")
        .unwrap();
    assert_eq!(expanded, scan("100", false));
    assert_eq!(expanded["refinements"]["replaced"], 1);
    assert_eq!(expanded["listing"]["skipped"]["symlink"], 1);
    assert_eq!(expanded["refinements"]["skipped"]["symlink"], 6);
    assert_eq!(expanded["totals"]["skipped"]["symlink"], 2);
    assert_eq!(
        breakdown,
        json!({
            "listing": {"profiles":[{"profile":"certificate","visits":1}],"unmatched_visits":0},
            "refinements": {"profiles":[{"profile":"crypto-material","visits":6}],"unmatched_visits":0},
            "scans": {"profiles":[{"profile":"dotenv","visits":1}],"unmatched_visits":1}
        })
    );

    let fallback = scan("4", true);
    assert_eq!(fallback["refinements"]["attempted"], 1);
    assert_eq!(fallback["refinements"]["replaced"], 0);
    assert_eq!(
        fallback["refinements"]["rejected"],
        json!({"listing_incomplete":1})
    );
    assert_eq!(fallback["partition_stops"], json!({"entry_limit":1}));
    assert_eq!(fallback["totals"]["skipped"]["symlink"], 4);
    assert_eq!(
        fallback["symlink_profiles"]["refinements"],
        json!({"profiles":[],"unmatched_visits":0})
    );
    assert_eq!(
        fallback["symlink_profiles"]["scans"],
        json!({"profiles":[{"profile":"crypto-material","visits":2},
                           {"profile":"dotenv","visits":1}],"unmatched_visits":1})
    );

    let refused = cli(&[
        "scan-partitions",
        "--symlink-profiles",
        "--",
        root.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}

#[test]
fn partition_filename_profiles_count_replacement_scans_once() {
    use ds_domain::coverage::partition_summary::TreeSummary;
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let root = fixture.0.join("scope-CANARY");
    let child = root.join("child-CANARY");
    fs::create_dir_all(&child).unwrap();
    for path in [
        root.join("direct-CANARY.crt"),
        child.join("01-CANARY.crt"),
        child.join("02-CANARY.kdbx"),
        child.join("03-CANARY"),
        child.join("04-CANARY.crl"),
    ] {
        fs::write(path, b"SYNTHETIC-CANARY").unwrap();
    }
    symlink("missing-CANARY", root.join("link-CANARY.key")).unwrap();

    let scan = |listing_limit| {
        let output = cli(&[
            "scan-partitions",
            "--summary",
            "--filename-profiles",
            "--symlink-profiles",
            "--refine-entry-limits",
            "--partition-max-entries",
            "3",
            "--max-entries",
            listing_limit,
            "--",
            root.to_str().unwrap(),
        ]);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty());
        assert!(!std::str::from_utf8(&output.stdout)
            .unwrap()
            .contains("CANARY"));
        assert!(TreeSummary::decode(&output.stdout).is_some());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let complete = scan("100");
    assert_eq!(complete["schema_version"], 2);
    assert_eq!(complete["refinements"]["replaced"], 1);
    assert_eq!(complete["totals"]["candidate_paths"], 5);
    assert_eq!(
        complete["filename_profiles"],
        json!({"certificate":2,"keepass":1,"unprofiled-file":1,"x509-revocation-list":1})
    );
    assert_eq!(
        complete["symlink_profiles"]["listing"]["profiles"],
        json!([{"profile":"key-material","visits":1}])
    );
    let partial = scan("4");
    assert_eq!(partial["refinements"]["replaced"], 0);
    assert_eq!(partial["partition_stops"], json!({"entry_limit":1}));
    assert_eq!(partial["totals"]["candidate_paths"], 3);
    let child_only = crate::run(
        &["--summary", "--filename-profiles", "--max-entries", "3"],
        &[&child],
    );
    assert_eq!(child_only.status.code(), Some(2));
    let child_only: Value = serde_json::from_slice(&child_only.stdout).unwrap();
    let mut retained = child_only["filename_profiles"].clone();
    let certificate = retained["certificate"].as_u64().unwrap_or_default();
    retained["certificate"] = json!(certificate + 1);
    assert_eq!(partial["filename_profiles"], retained);

    for counts in [
        json!({"certificate":3,"keepass":1,"x509-revocation-list":1}),
        json!({"certificate":2,"keepass":1,"unprofiled-file":1}),
        json!({"certificate":2,"keepass":1,"unprofiled-file":1,"path":1}),
    ] {
        let mut invalid = complete.clone();
        invalid["filename_profiles"] = counts;
        assert!(TreeSummary::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    let refused = cli(&[
        "scan-partitions",
        "--filename-profiles",
        "--",
        root.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}

#[test]
fn partition_summary_compacts_wide_replacement_queues() {
    let fixture = Fixture::new();
    let mut root = fixture.0.join("root-CANARY");
    for level in 0..8 {
        root.push(format!("level-{level}-{}", "x".repeat(220)));
    }
    let make_branch = |directory: &std::path::Path, files| {
        fs::create_dir_all(directory).unwrap();
        let mut branch_path_bytes = 0;
        for index in 0..files {
            let file = directory.join(format!("unprofiled-{index:04}"));
            branch_path_bytes += file.as_os_str().as_encoded_bytes().len();
            fs::File::create_new(file).unwrap();
        }
        branch_path_bytes
    };
    let alpha = make_branch(&root.join("alpha"), 2400);
    let beta = make_branch(&root.join("beta"), 2400);
    assert!(alpha + beta > ds_discovery::MAX_SCAN_PATH_BYTES);

    let scan = |expected| {
        let output = cli(&[
            "scan-partitions",
            "--summary",
            "--refine-entry-limits",
            "--max-entries",
            "12000",
            "--partition-max-entries",
            "500",
            "--",
            root.to_str().unwrap(),
        ]);
        assert!(output.stderr.is_empty());
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        let summary: Value = serde_json::from_str(text).unwrap();
        assert_eq!(output.status.code(), Some(expected), "{summary}");
        summary
    };
    let summary = scan(0);
    assert_eq!(summary["refinements"]["attempted"], 2);
    assert_eq!(summary["refinements"]["replaced"], 2);
    assert!(
        summary["refinements"]["peak_pending_path_bytes"]
            .as_u64()
            .unwrap()
            < 1024 * 1024
    );
    assert_eq!(summary["totals"]["regular_file_visits"], 4800);
    assert_eq!(summary["totals"]["candidate_paths"], 4800);
    assert_eq!(summary["totals"]["skipped"], json!({}));
    assert!(summary.get("partition_stops").is_none());

    let nested = make_branch(&root.join("alpha/nested"), 4800);
    assert!(nested > ds_discovery::MAX_SCAN_PATH_BYTES);
    let expanded = scan(0);
    assert_eq!(expanded["refinements"]["attempted"], 3);
    assert_eq!(expanded["refinements"]["replaced"], 3);
    assert!(expanded.get("partition_stops").is_none());
    assert_eq!(expanded["totals"]["regular_file_visits"], 9600);
    assert_eq!(expanded["totals"]["candidate_paths"], 9600);
    assert_eq!(expanded["totals"]["skipped"], json!({}));
}

#[test]
fn partition_summary_refines_entry_limited_scopes_without_double_counting() {
    let fixture = Fixture::new();
    let root = fixture.0.join("root-CANARY");
    let overflow = root.join("overflow");
    let left = overflow.join("left");
    let nested = overflow.join("intermediate/nested");
    fs::create_dir_all(&left).unwrap();
    fs::create_dir_all(&nested).unwrap();
    for path in [
        left.join("one"),
        nested.join("two"),
        overflow.join("three"),
        overflow.join("four"),
        overflow.join("five"),
    ] {
        fs::write(path, "content-CANARY").unwrap();
    }

    let run = |listing_limit, refine, expected| {
        let mut args = vec![
            "scan-partitions",
            "--summary",
            "--max-entries",
            listing_limit,
            "--partition-max-entries",
            "2",
        ];
        if refine {
            args.push("--refine-entry-limits");
        }
        args.extend(["--", root.to_str().unwrap()]);
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(expected), "{output:?}");
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("targets_hex"));
        serde_json::from_str::<Value>(text).unwrap()
    };

    let original = run("100", false, 2);
    assert!(original.get("refinements").is_none());
    let fallback = run("2", true, 2);
    assert_eq!(fallback["partitions"], original["partitions"]);
    assert_eq!(fallback["totals"], original["totals"]);
    assert_eq!(fallback["refinements"]["attempted"], 1);
    assert_eq!(fallback["refinements"]["replaced"], 0);

    let complete = run("100", true, 0);
    assert_eq!(complete["refinements"]["replaced"], 2);
    assert_eq!(complete["refinements"]["listing_visited"], 6);
    assert_eq!(
        complete["partitions"],
        json!({"planned":4,"complete":4,"partial":0,"refused":0,"unvisited":0})
    );
    assert_eq!(complete["totals"]["candidate_paths"], 5);
    assert_eq!(complete["totals"]["regular_file_visits"], 5);
    assert_eq!(complete["content_examined"], false);

    std::os::unix::fs::symlink(&fixture.0, overflow.join("excluded")).unwrap();
    let excluded = run("100", true, 2);
    assert_eq!(excluded["refinements"]["skipped"], json!({"symlink":1}));
    assert_eq!(excluded["partitions"], complete["partitions"]);
    assert_eq!(excluded["totals"]["candidate_paths"], 5);
}
