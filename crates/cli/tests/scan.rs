#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
#[path = "scan/ansible_vault.rs"]
mod ansible_vault;
#[path = "scan/apache_auth.rs"]
mod apache_auth;
#[path = "scan/apache_tls.rs"]
mod apache_tls;
#[path = "scan/capture_impact_comparison.rs"]
mod capture_impact_comparison;
#[path = "scan/capture_lineage.rs"]
mod capture_lineage;
#[path = "scan/capture_partitions.rs"]
mod capture_partitions;
#[path = "scan/cargo_registry.rs"]
mod cargo_registry;
#[path = "scan/compose.rs"]
mod compose;
#[path = "scan/git_credentials.rs"]
mod git_credentials;
#[path = "scan/google_external_account.rs"]
mod google_external_account;
#[path = "scan/gradle.rs"]
mod gradle;
#[path = "scan/java_tls.rs"]
mod java_tls;
#[path = "scan/kubeconfig.rs"]
mod kubeconfig;
#[path = "scan/local_formats.rs"]
mod local_formats;
#[path = "scan/local_identities.rs"]
mod local_identities;
#[path = "scan/maven.rs"]
mod maven;
#[path = "scan/move_review.rs"]
mod move_review;
#[path = "scan/networkmanager.rs"]
mod networkmanager;
#[path = "scan/nginx_tls.rs"]
mod nginx_tls;
#[path = "scan/npm_auth.rs"]
mod npm_auth;
#[path = "scan/npm_lineage.rs"]
mod npm_lineage;
#[path = "scan/occurrence_archive.rs"]
mod occurrence_archive;
#[path = "scan/openvpn.rs"]
mod openvpn;
#[path = "scan/postgres_service.rs"]
mod postgres_service;
#[path = "scan/postgres_tls.rs"]
mod postgres_tls;
#[path = "scan/python_registry.rs"]
mod python_registry;
#[path = "scan/revocation_profiles.rs"]
mod revocation_profiles;
#[path = "scan/ssh_config.rs"]
mod ssh_config;
#[path = "scan/ssh_workloads.rs"]
mod ssh_workloads;
#[path = "scan/systemd_lineage.rs"]
mod systemd_lineage;
#[path = "scan/terraform_state.rs"]
mod terraform_state;

static COUNTER: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = Path::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .parent()
            .unwrap()
            .join(format!(
                "ds-synthetic-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}
impl Fixture {
    fn keys(&self) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt;
        let keys = self.0.join("keys");
        fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
        let path = keys.to_str().unwrap();
        let output = cli(&["init-key", path]);
        if !(output.status.success() && output.stdout.is_empty() && output.stderr.is_empty()) {
            let check = cli(&["init-key", "--check", path]);
            let diagnostic: serde_json::Value =
                serde_json::from_slice(&check.stderr).unwrap_or_default();
            let reason = diagnostic["reason"]
                .as_str()
                .or_else(|| diagnostic["error"].as_str())
                .filter(|value| {
                    !value.is_empty()
                        && value.len() <= 64
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
                });
            let reason = reason.unwrap_or(if check.status.success() {
                "key_scope_admitted_on_recheck"
            } else {
                "key_scope_diagnostic_unavailable"
            });
            panic!(
                "synthetic SQLCipher key initialization failed ({}), {reason}",
                output.status
            );
        }
        keys
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn identity_format_evidence_replays_the_selected_event_and_cutoff() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let source = fixture.0.join("scope");
    let db = fixture.0.join("catalog");
    for path in [&source, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = source.join("pairing-canary.env");
    fs::write(
        &config,
        b"Synthetic entry\nAuthorization: Bearer synthetic-pairing-canary\n",
    )
    .unwrap();
    let keys_path = fixture.keys();
    let keys = keys_path.to_str().unwrap();
    let db = db.to_str().unwrap();
    let domain = "domain.synthetic";
    let target = config.to_str().unwrap();
    let at = "2026-03-01T00:00:00Z";
    let later = "2026-03-02T00:00:00Z";
    let end = "2026-03-03T00:00:00Z";
    let query = |args: &[&str]| {
        let output = cli(args);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    assert!(
        cli(&["scan", target, "--save", db, keys, domain, "scan-one"])
            .status
            .success()
    );
    query(&[
        "assign",
        db,
        keys,
        domain,
        "scan-one",
        "occ.00000",
        "11",
        "0",
        "7",
        "1",
        at,
    ]);
    let save_sample = |run, time| {
        let captured = cli(&["synthetic-format-file", target, "--snapshot", time]);
        assert!(captured.status.success());
        let mut writer = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(["put-format", db, keys, domain, run])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writer
            .stdin
            .take()
            .unwrap()
            .write_all(&captured.stdout)
            .unwrap();
        assert!(writer.wait_with_output().unwrap().status.success());
    };
    save_sample("report-a", at);
    fs::write(&config, br#"{"token":"${SYNTHETIC_REFERENCE}"}"#).unwrap();
    save_sample("report-b", later);

    let first = [
        "declare-identity-format",
        db,
        keys,
        domain,
        "11",
        "0",
        at,
        "report-a",
        "0",
    ];
    assert_eq!(query(&first), json!({"sequence":1}));
    assert_eq!(query(&first), json!({"sequence":1}));
    for args in [
        [
            "declare-identity-format",
            db,
            keys,
            domain,
            "99",
            "0",
            at,
            "report-a",
            "0",
        ],
        [
            "declare-identity-format",
            db,
            keys,
            domain,
            "11",
            "1",
            at,
            "report-b",
            "0",
        ],
        [
            "declare-identity-format",
            db,
            keys,
            domain,
            "11",
            "1",
            later,
            "report-b",
            "1",
        ],
        [
            "declare-identity-format",
            db,
            keys,
            domain,
            "11",
            "0",
            later,
            "report-b",
            "0",
        ],
    ] {
        assert!(!cli(&args).status.success());
    }
    assert_eq!(
        query(&[
            "declare-identity-format",
            db,
            keys,
            domain,
            "11",
            "1",
            later,
            "report-b",
            "0"
        ]),
        json!({"sequence":2})
    );
    let view = |time, cutoff| {
        query(&[
            "identity-view",
            db,
            keys,
            domain,
            "7",
            time,
            "--formats-through",
            cutoff,
            "overview",
        ])
    };
    let historical = view(end, "1");
    assert_eq!(historical["identity_view"]["formats_through"], 1);
    let link = &historical["identity_view"]["members"][0]["format_evidence"];
    assert_eq!(link["format_run"], "report-a");
    assert_eq!(link["confidence"], "declared");
    assert_eq!(
        link["sample"]["observations"],
        json!(["other-text", "credential-pattern-http-bearer"])
    );
    assert_eq!(
        view(at, "2")["identity_view"]["members"][0]["format_evidence"]["sequence"],
        1
    );
    assert_eq!(
        view(at, "2")["identity_view"]["members"][0]["format_evidence_head"],
        2
    );
    let newer = view(end, "2");
    assert_eq!(
        newer["identity_view"]["members"][0]["format_evidence"]["sample"]["observations"],
        json!([
            "json-object",
            "potential-credential-field",
            "credential-value-reference"
        ])
    );

    let cleared = query(&[
        "declare-identity-format",
        db,
        keys,
        domain,
        "11",
        "2",
        end,
        "--clear",
    ]);
    assert_eq!(cleared, json!({"sequence":3}));
    assert_eq!(
        view(end, "3")["identity_view"]["members"][0]["format_evidence"]["sample"],
        Value::Null
    );
    query(&[
        "assign",
        db,
        keys,
        domain,
        "scan-one",
        "occ.00000",
        "12",
        "11",
        "7",
        "2",
        end,
    ]);
    let effective = view(end, "3");
    assert_eq!(effective["identity_view"]["members"][0]["event"], 12);
    assert!(effective["identity_view"]["members"][0]
        .get("format_evidence")
        .is_none());
    let replay = query(&[
        "identity-view",
        db,
        keys,
        domain,
        "7",
        end,
        "--through",
        "1",
        "--formats-through",
        "1",
        "overview",
    ]);
    assert_eq!(
        replay["identity_view"]["members"][0]["format_evidence"],
        *link
    );
    let export = |options: &[&str]| {
        let mut args = vec!["identity-snapshot", db, keys, domain, "7", end];
        args.extend_from_slice(options);
        query(&args)
    };
    let plain = export(&["--through", "1"]);
    assert_eq!(plain["schema_version"], 1);
    assert!(plain.get("formats").is_none());
    let snapshot = export(&["--through", "1", "--formats-through", "1"]);
    assert_eq!(snapshot["schema_version"], 2);
    assert_eq!(
        snapshot["formats"]["declarations"],
        json!([{
            "membership_sequence": 1,
            "sequence": 1,
            "effective_ns": link["effective_ns"],
            "sample": link["sample"]
        }])
    );
    let pipe = |args: &[&str], data: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(data).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let reopen = |args: &[&str], data: &Value| {
        let output = pipe(args, data);
        assert!(output.status.success() && output.stderr.is_empty());
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let screen = reopen(&["from-identity-snapshot", "overview"], &snapshot);
    let bearer = "credential-pattern-http-bearer";
    let find_args = ["from-identity-snapshot", "find-evidence", bearer];
    let found = reopen(&find_args, &snapshot)["result"].clone();
    assert_eq!(found["label"], bearer);
    assert_eq!(found["formats_through"], 1);
    assert_eq!(found["page"]["items"][0]["id"], "occ.1.00000");
    assert_eq!(found["page"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(found["page"]["absence_is_not_proof"], true);
    assert_eq!(
        found["declarations"],
        json!({"occ.1.00000": snapshot["formats"]["declarations"][0]})
    );
    assert!(!found.to_string().contains("canary"));
    assert!(found["observations"].as_array().unwrap().iter().all(|row| {
        !row["rule_id"]
            .as_str()
            .unwrap_or_default()
            .ends_with(bearer)
    }));
    let local_find = |time, cutoff, label| {
        query(&[
            "identity-view",
            db,
            keys,
            domain,
            "7",
            time,
            "--through",
            "1",
            "--formats-through",
            cutoff,
            "find-evidence",
            label,
        ])["result"]
            .clone()
    };
    let local = local_find(end, "1", bearer);
    for field in ["label", "formats_through", "page", "declarations"] {
        assert_eq!(local[field], found[field], "{field}");
    }
    assert_eq!(
        local_find(at, "3", bearer)["declarations"],
        found["declarations"]
    );
    let corrected = local_find(end, "2", "credential-value-reference");
    assert_eq!(corrected["declarations"]["occ.1.00000"]["sequence"], 2);
    for cutoff in ["0", "2", "3"] {
        let empty = local_find(end, cutoff, bearer);
        assert_eq!(empty["page"]["items"], json!([]));
        assert_eq!(empty["declarations"], json!({}));
        let later_page = export(&["--through", "1", "--formats-through", cutoff]);
        assert_eq!(
            reopen(&find_args, &later_page)["result"]["declarations"],
            json!({})
        );
    }
    assert!(!pipe(&find_args, &plain).status.success());
    assert!(!pipe(
        &[
            "from-identity-snapshot",
            "find-evidence",
            "credential-pattern"
        ],
        &snapshot
    )
    .status
    .success());
    let ns = |time| {
        ds_domain::graph::timestamp(time)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let observed = ns("2099-01-01T00:00:00Z");
    let mut references: Vec<_> = (200..233).map(|workload| {
        json!({"workload":workload,"occurrence":0,"observed_ns":observed,"valid_from_ns":ns(at)})
    }).collect();
    references.push(json!({"workload":7,"occurrence":0,"observed_ns":observed,"valid_from_ns":ns(at),"valid_to_ns":ns(end)}));
    let lineage = reopen(
        &["lineage-snapshot", db, keys, domain, "scan-one"],
        &json!(references),
    );
    assert_eq!(
        reopen(&["put-lineage", db, keys, domain, "scan-one"], &lineage),
        json!({"stored":true})
    );
    let impact_args = ["from-identity-snapshot", "impact-evidence", bearer];
    let attached = export(&[
        "--through",
        "1",
        "--with-references",
        "--formats-through",
        "1",
    ]);
    let impact = reopen(&impact_args, &attached)["result"].clone();
    assert_eq!(impact["context"]["references_through"], 1);
    assert_eq!(impact["workload_count"], 33);
    assert_eq!(impact["workloads"].as_array().unwrap().len(), 32);
    assert_eq!(impact["workloads"][0]["id"], "workload.1.200");
    assert_eq!(
        impact["workloads"][0]["references"][0]["id"],
        "reference.1.200.00000"
    );
    assert_eq!(
        impact["members"]["occ.1.00000"]["membership"]["to_id"],
        "version.7.1"
    );
    assert_eq!(
        impact["members"]["occ.1.00000"]["declaration"]["sequence"],
        1
    );
    let cursor = impact["next_after_workload"].as_str().unwrap();
    let mut next = impact_args.to_vec();
    next.push(cursor);
    let continued = reopen(&next, &attached);
    assert_eq!(
        continued["result"]["workloads"].as_array().unwrap().len(),
        1
    );
    assert_eq!(continued["result"]["workloads"][0]["id"], "workload.1.232");
    assert!(continued["result"]["next_after_workload"].is_null());
    assert!(!pipe(
        &[impact_args[0], impact_args[1], bearer, "workload.1.7"],
        &attached
    )
    .status
    .success());
    assert!(!pipe(&impact_args, &snapshot).status.success());
    let local_impact = |references, formats| {
        query(&[
            "identity-view",
            db,
            keys,
            domain,
            "7",
            end,
            "--through",
            "1",
            "--references-through",
            references,
            "--formats-through",
            formats,
            "impact-evidence",
            bearer,
        ])
    };
    assert_eq!(local_impact("1", "1")["result"], impact);
    assert_eq!(local_impact("0", "1")["result"]["workloads"], json!([]));
    assert_eq!(local_impact("1", "3")["result"]["workloads"], json!([]));
    let occurrence = |options: &[&str]| {
        let mut args = vec![
            "identity-occurrence-snapshot",
            db,
            keys,
            domain,
            "scan-one",
            "occ.00000",
            end,
        ];
        args.extend_from_slice(options);
        let snapshot = query(&args);
        assert!(!snapshot.to_string().contains("scan-one"));
        snapshot
    };
    let pinned = occurrence(&["--through", "1"]);
    assert_eq!(pinned["decision"]["run"], 1);
    assert_eq!(pinned["decision"]["through"], 1);
    assert_eq!(
        pinned["decision"]["declaration"]["declaration"]["event"],
        11
    );
    assert_eq!(
        pinned["history"]["items"],
        json!([pinned["decision"]["declaration"]])
    );
    let latest = occurrence(&["--after", "1"]);
    assert_eq!(latest["history"]["previous_event"], 11);
    assert_eq!(latest["decision"]["through"], 2);
    assert_eq!(
        latest["decision"]["declaration"]["declaration"]["event"],
        12
    );
    assert_eq!(
        reopen(&["from-identity-occurrence-snapshot"], &latest)["result"],
        latest
    );
    let history_args = ["identity-asset-history", db, keys, domain, "7"];
    let history = query(&history_args);
    assert!(!history.to_string().contains("scan-one"));
    assert_eq!(history["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        history["items"][0]["current"],
        pinned["decision"]["declaration"]
    );
    assert_eq!(
        history["items"][1]["current"],
        latest["decision"]["declaration"]
    );
    assert_eq!(
        history["items"][1]["previous"],
        history["items"][0]["current"]
    );
    assert_eq!(
        reopen(&["from-identity-asset-history"], &history)["result"],
        history
    );
    let mut malformed = history;
    malformed["items"][1]["previous"]["declaration"]["run"] = json!(2);
    assert!(!pipe(&["from-identity-asset-history"], &malformed)
        .status
        .success());

    let journal_args = ["identity-journal", db, keys, domain];
    let journal = query(&journal_args);
    assert!(!journal.to_string().contains("scan-one"));
    assert_eq!(journal["through"], 2);
    assert_eq!(journal["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        journal["items"][1]["previous"],
        journal["items"][0]["current"]
    );
    assert_eq!(
        reopen(&["from-identity-journal"], &journal)["result"],
        journal
    );
    let continued = query(&[&journal_args[..], &["--through", "2", "--after", "1"]].concat());
    assert_eq!(continued["items"], json!([journal["items"][1]]));
    assert!(!cli(&[&journal_args[..], &["--after", "1"]].concat())
        .status
        .success());
    for (pointer, value) in [
        ("/next_after", json!(1)),
        ("/items/0/current/sequence", json!(2)),
        ("/items/1/previous/declaration/version", json!(77)),
        ("/items/1/previous", Value::Null),
    ] {
        let mut malformed = journal.clone();
        *malformed.pointer_mut(pointer).unwrap() = value;
        assert!(!pipe(&["from-identity-journal"], &malformed)
            .status
            .success());
    }

    let timeline = query(&[
        "identity-asset-timeline",
        db,
        keys,
        domain,
        "7",
        at,
        end,
        "--through",
        "2",
    ]);
    assert_eq!(timeline["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        timeline["items"][0]["previous"],
        pinned["decision"]["declaration"]
    );
    assert_eq!(
        timeline["items"][0]["current"],
        latest["decision"]["declaration"]
    );
    assert_eq!(
        reopen(&["from-identity-asset-timeline"], &timeline)["result"],
        timeline
    );
    let after_ns = timeline["items"][0]["current"]["declaration"]["effective_ns"].to_string();
    let continued = query(&[
        "identity-asset-timeline",
        db,
        keys,
        domain,
        "7",
        at,
        end,
        "--through",
        "2",
        "--after",
        &after_ns,
        "2",
    ]);
    assert_eq!(continued["items"], json!([]));
    assert_eq!(continued["after"]["sequence"], 2);
    let mut malformed_timeline = timeline;
    malformed_timeline["items"][0]["previous"]["declaration"]["effective_ns"] =
        malformed_timeline["items"][0]["current"]["declaration"]["effective_ns"].clone();
    assert!(
        !pipe(&["from-identity-asset-timeline"], &malformed_timeline)
            .status
            .success()
    );

    let comparison_args = [
        "identity-occurrence-comparison",
        db,
        keys,
        domain,
        "scan-one",
        "occ.00000",
        at,
        end,
    ];
    let mut paged = comparison_args.to_vec();
    paged.extend(["--through", "2", "--after", "1"]);
    let paired = query(&paged);
    assert!(!paired.to_string().contains("scan-one"));
    assert_eq!(paired["earlier"]["through"], 2);
    assert_eq!(
        paired["earlier"]["declaration"],
        pinned["decision"]["declaration"]
    );
    assert_eq!(paired["later"], latest["decision"]);
    assert_eq!(paired["history"], latest["history"]);
    assert_eq!(
        reopen(&["from-identity-occurrence-comparison"], &paired)["result"],
        json!({"change": "version_changed", "comparison": paired})
    );
    let mut pinned_pair = comparison_args.to_vec();
    pinned_pair.extend(["--through", "1"]);
    let paired = query(&pinned_pair);
    assert_eq!(
        reopen(&["from-identity-occurrence-comparison"], &paired)["result"]["change"],
        "same_declaration"
    );
    assert_eq!(
        screen["identity_snapshot"]["format_evidence"]["members"]["occ.1.00000"],
        snapshot["formats"]["declarations"][0]
    );
    assert_eq!(screen["identity_snapshot"]["format_evidence"]["through"], 1);
    let withdrawn = export(&["--through", "1", "--with-format-evidence"]);
    assert_eq!(withdrawn["formats"]["through"], 3);
    assert_eq!(
        withdrawn["formats"]["declarations"][0]["sample"],
        Value::Null
    );
    assert_eq!(
        export(&["--with-format-evidence"])["formats"]["declarations"],
        json!([])
    );
    let compare = |cmd, start, end, opts: &[&str]| {
        let mut args = vec![cmd, db, keys, domain, "7", start, end];
        args.extend_from_slice(opts);
        query(&args)
    };
    for (start, end, opts, kind) in [
        (
            "2026-02-28T00:00:00Z",
            at,
            &["--through", "1", "--formats-through", "1"][..],
            "declared",
        ),
        (at, later, &["--formats-through", "2"], "updated"),
        (
            later,
            end,
            &["--through", "1", "--with-format-evidence"],
            "withdrawn",
        ),
        (later, end, &["--with-format-evidence"], "membership_ended"),
    ] {
        let local = compare("identity-impact-diff", start, end, opts);
        let snapshot = compare("identity-comparison-snapshot", start, end, opts);
        assert_eq!(snapshot["schema_version"], 2);
        let serialized = serde_json::to_string(&snapshot).unwrap();
        for forbidden in [
            "report-a",
            "report-b",
            "scan-one",
            "format_run",
            "format_evidence_head",
        ] {
            assert!(!serialized.contains(forbidden));
        }
        let replayed = reopen(&["from-identity-comparison-snapshot"], &snapshot);
        let formats = &replayed["result"]["format_evidence"];
        assert_eq!(formats, &local["result"]["format_evidence"]);
        assert_eq!(formats["changes"].as_array().unwrap().len(), 1);
        assert_eq!(formats["changes"][0]["occurrence"], "occ.1.00000");
        assert_eq!(formats["changes"][0]["kind"], kind);
        assert_eq!(replayed["result"]["changes"], local["result"]["changes"]);
    }
    let unchanged = compare(
        "identity-impact-diff",
        at,
        end,
        &["--through", "1", "--formats-through", "1"],
    );
    assert_eq!(
        unchanged["result"]["format_evidence"],
        json!({"through":1,"changes":[]})
    );
    let updated = compare(
        "identity-comparison-snapshot",
        at,
        later,
        &["--with-references", "--formats-through", "2"],
    );
    assert_eq!(
        reopen(
            &["put-identity-comparison", db, keys, domain, "format-pair"],
            &updated
        ),
        json!({"stored":true})
    );
    query(&[
        "declare-identity-format",
        db,
        keys,
        domain,
        "11",
        "3",
        end,
        "report-a",
        "0",
    ]);
    let stored = query(&["get-identity-comparison", db, keys, domain, "format-pair"]);
    assert_eq!(stored, updated);
    let workload_query = ["from-identity-comparison-snapshot", "workloads"];
    assert_eq!(
        reopen(&workload_query, &stored)["result"]["items"],
        json!([])
    );
    let filtered_args = [workload_query[0], workload_query[1], "--evidence", bearer];
    let filtered = reopen(&filtered_args, &stored);
    let report = &filtered["result"];
    assert_eq!(
        report["evidence"],
        json!({"label": bearer, "formats_through": 2})
    );
    assert_eq!(report["items"].as_array().unwrap().len(), 32);
    let first = &report["items"][0];
    assert_eq!(first["workload_id"], "workload.1.200");
    assert_eq!(first["kind"], "earlier_only");
    assert_eq!(first["before"]["references"][0]["format_sequence"], 1);
    let only_format = &first["reference_changes"][0];
    assert_eq!(only_format["format_evidence"]["before"]["sequence"], 1);
    assert_eq!(only_format["format_evidence"]["after"]["sequence"], 2);
    assert!(only_format.get("boundary").is_none());
    assert!(only_format.get("membership").is_none());
    let cursor = report["next_after"].as_str().unwrap();
    let mut next = filtered_args.to_vec();
    next.push(cursor);
    assert_eq!(
        reopen(&next, &stored)["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let later_match = reopen(
        &[
            workload_query[0],
            workload_query[1],
            "--evidence",
            "credential-value-reference",
        ],
        &stored,
    );
    assert_eq!(later_match["result"]["items"][0]["kind"], "later_only");
    let withdrawn = compare(
        "identity-comparison-snapshot",
        later,
        end,
        &[
            "--through",
            "1",
            "--with-references",
            "--formats-through",
            "3",
        ],
    );
    let later_only_label = [
        workload_query[0],
        workload_query[1],
        "--evidence",
        "credential-value-reference",
    ];
    let changes = reopen(&later_only_label, &withdrawn);
    assert_eq!(
        changes["result"]["items"][0]["reference_changes"][0]["format_evidence"]["after"]["sample"],
        Value::Null
    );
    let without_formats = compare(
        "identity-comparison-snapshot",
        at,
        later,
        &["--with-references"],
    );
    assert!(!pipe(&filtered_args, &without_formats).status.success());
    let without_references = compare(
        "identity-comparison-snapshot",
        at,
        later,
        &["--formats-through", "2"],
    );
    assert!(!pipe(&filtered_args, &without_references).status.success());
    let replayed = reopen(&["from-identity-comparison-snapshot"], &stored);
    assert_eq!(replayed["result"]["format_evidence"]["through"], 2);
    assert_eq!(
        replayed["result"]["format_evidence"]["changes"][0]["kind"],
        "updated"
    );
    let selected = reopen(
        &[
            "from-identity-comparison-snapshot",
            "assertion",
            "membership.occurrence.1",
        ],
        &stored,
    );
    let details = &selected["result"];
    let evidence = &details["before"]["evidence"];
    assert_eq!(evidence, &details["after"]["evidence"]);
    assert_eq!(evidence["relationship"]["confidence"], "declared");
    assert_eq!(
        evidence["relationship"]["valid_from"],
        "2026-03-01T00:00:00+00:00"
    );
    assert_eq!(
        evidence["observations"][0]["rule_id"],
        "identity.membership.v1"
    );
    assert!(!selected.to_string().contains("scan-one"));
    let refused = pipe(
        &[
            "from-identity-comparison-snapshot",
            "assertion",
            "filename.1.0",
        ],
        &stored,
    );
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let summaries = query(&["list-identity-comparisons", db, keys, domain]);
    assert_eq!(summaries["runs"][0]["formats_through"], 2);
    let next_day = "2026-03-04T00:00:00Z";
    query(&[
        "assign",
        db,
        keys,
        domain,
        "scan-one",
        "occ.00000",
        "13",
        "12",
        "7",
        "2",
        next_day,
    ]);
    let direct = compare("identity-impact-diff", end, next_day, &[]);
    let snapshot = compare("identity-comparison-snapshot", end, next_day, &[]);
    let replayed = reopen(&["from-identity-comparison-snapshot"], &snapshot);
    assert_eq!(
        direct["result"]["changes"],
        json!({"gained":[],"lost":[],"changed":[]})
    );
    let changes = &direct["result"]["assertion_changes"];
    assert_eq!(*changes, replayed["result"]["assertion_changes"]);
    assert_eq!(
        changes,
        &json!([
            {
                "kind": "support_changed", "relation": "VERSION_OF",
                "from_id": "version.7.2", "to_id": "asset.7",
                "before": [{"relationship_id":"membership.version.2","confidence":"declared"}],
                "after": [{"relationship_id":"membership.version.3","confidence":"declared"}]
            },
            {
                "kind": "support_changed", "relation": "OCCURRENCE_OF",
                "from_id": "occ.1.00000", "to_id": "version.7.2",
                "before": [{"relationship_id":"membership.occurrence.2","confidence":"declared"}],
                "after": [{"relationship_id":"membership.occurrence.3","confidence":"declared"}]
            }
        ])
    );
    assert_eq!(query(&["verify", db, keys, domain])["verified"], true);
}

#[test]
fn compares_two_synthetic_format_captures_and_replays_saved_reports() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let before = fixture.0.join("capture-before-canary");
    let after = fixture.0.join("capture-after-canary");
    let unrelated = fixture.0.join("unrelated-canary");
    fs::write(
        &before,
        b"Synthetic entry\nAuthorization: Bearer synthetic-diff-canary\n",
    )
    .unwrap();
    fs::write(&after, br#"{"token":"${SYNTHETIC_VARIABLE}"}"#).unwrap();
    fs::write(&unrelated, b"SQLite format 3\0").unwrap();
    let at = "2026-03-01T00:00:00Z";
    let later = "2026-03-02T00:00:00Z";
    let before = before.to_str().unwrap();
    let after = after.to_str().unwrap();
    let unrelated = unrelated.to_str().unwrap();
    let pipe = |args: &[&str], input: &[u8]| {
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
    };
    let checked = |output: &std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let raw = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in [
            "canary",
            "SYNTHETIC_VARIABLE",
            "sqlite_header",
            "sqlite-header",
        ] {
            assert!(!raw.contains(forbidden));
        }
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let direct = cli(&[
        "synthetic-formats-between",
        at,
        before,
        later,
        after,
        "changes",
    ]);
    let direct = checked(&direct);
    assert_eq!(
        direct["result"]["observed_earlier_only"],
        json!(["other-text", "credential-pattern-http-bearer"])
    );
    assert_eq!(
        direct["result"]["observed_later_only"],
        json!([
            "json-object",
            "potential-credential-field",
            "credential-value-reference"
        ])
    );
    assert_eq!(direct["result"]["observed_in_both"], json!([]));
    assert_eq!(
        direct["result"]["credential_evidence_changes"],
        json!([
            {
                "label":"credential-pattern-http-bearer",
                "earlier":{"status":"observed"},
                "later":{"status":"no_match"}
            },
            {
                "label":"potential-credential-field",
                "earlier":{"status":"unassessed","reason":"unsupported_format"},
                "later":{"status":"observed"}
            },
            {
                "label":"credential-value-reference",
                "earlier":{"status":"unassessed","reason":"unsupported_format"},
                "later":{"status":"observed"}
            }
        ])
    );
    assert_eq!(direct["result"]["pairing"], "caller_selected");
    assert_eq!(direct["result"]["incomplete_source_coverage"], true);
    let repeat = cli(&[
        "synthetic-formats-between",
        at,
        before,
        later,
        before,
        "changes",
    ]);
    assert!(!repeat.status.success() && repeat.stdout.is_empty());

    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let domain = "domain.synthetic";
    let mut reports = Vec::new();
    for (run, time, path) in [("one", at, before), ("two", later, after)] {
        let scan = cli(&[
            "synthetic-format-files",
            time,
            "--with-profiles",
            "--",
            unrelated,
            path,
        ]);
        assert!(scan.status.success() && scan.stderr.is_empty());
        assert!(pipe(&["put-format", db, keys, domain, run], &scan.stdout)
            .status
            .success());
        let get = cli(&["get-format", db, keys, domain, run]);
        assert!(get.status.success() && get.stderr.is_empty());
        reports.extend(get.stdout);
    }
    let saved = pipe(
        &["compare-format-snapshots", "1", "1", "snapshot"],
        &reports,
    );
    let projected = checked(&saved);
    assert_eq!(projected["earlier"]["position"], 1);
    assert_eq!(projected["later"]["position"], 1);
    let run = "review";
    let put = ["put-format-comparison", db, keys, domain, run];
    assert_eq!(checked(&pipe(&put, &saved.stdout)), json!({"stored":true}));
    assert_eq!(checked(&pipe(&put, &saved.stdout)), json!({"stored":true}));
    let page = checked(&cli(&["list-format-comparisons", db, keys, domain]));
    assert_eq!(page["runs"][0]["run"], run);
    assert_eq!(page["runs"][0]["earlier_position"], 1);
    assert_eq!(page["runs"][0]["later_position"], 1);
    let reopened = cli(&["get-format-comparison", db, keys, domain, run]);
    assert_eq!(checked(&reopened), projected);
    let direct_file = fixture.0.join("comparison-output");
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["get-format-comparison", db, keys, domain, run])
        .stdin(Stdio::null())
        .stdout(fs::File::create_new(&direct_file).unwrap())
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert_eq!(fs::metadata(direct_file).unwrap().len(), 0);
    let replay = pipe(&["from-format-comparison", "changes"], &reopened.stdout);
    let replay = checked(&replay);
    for field in [
        "observed_earlier_only",
        "observed_later_only",
        "observed_in_both",
        "credential_evidence_changes",
    ] {
        assert_eq!(replay["result"][field], direct["result"][field]);
    }
    let wrong = pipe(&["compare-format-snapshots", "2", "1", "changes"], &reports);
    assert!(!wrong.status.success() && wrong.stdout.is_empty());

    let separator = reports.iter().position(|byte| *byte == b'\n').unwrap();
    let mut archived: Value = serde_json::from_slice(&reports[..separator]).unwrap();
    archived["rule_version"] = json!(15);
    let inputs = [
        serde_json::to_vec(&archived).unwrap().as_slice(),
        &reports[separator..],
    ]
    .concat();
    let ordinary = pipe(&["compare-format-snapshots", "1", "1", "changes"], &inputs);
    assert!(!ordinary.status.success() && ordinary.stdout.is_empty());
    let opts = [
        "compare-format-snapshots",
        "1",
        "1",
        "--allow-different-rules",
    ];
    let snapshot = pipe(&[opts.as_slice(), &["snapshot"]].concat(), &inputs);
    let archived_pair = checked(&snapshot);
    assert_eq!(archived_pair["schema_version"], 2);
    assert_eq!(archived_pair["earlier_rule_version"], 15);
    assert_eq!(
        archived_pair["later_rule_version"],
        ds_domain::formats::RULE_VERSION
    );
    assert!(archived_pair.get("rule_version").is_none());
    assert_eq!(
        checked(&pipe(
            &["put-format-comparison", db, keys, domain, "different-rules"],
            &snapshot.stdout,
        )),
        json!({"stored":true})
    );
    let reopened = cli(&["get-format-comparison", db, keys, domain, "different-rules"]);
    assert_eq!(checked(&reopened), archived_pair);
    let replay = checked(&pipe(
        &["from-format-comparison", "changes"],
        &reopened.stdout,
    ));
    assert_eq!(
        replay,
        checked(&pipe(&[opts.as_slice(), &["changes"]].concat(), &inputs))
    );
    assert_eq!(replay["schema_version"], 2);
    let result = &replay["result"];
    assert_eq!(result["comparability"], "different_detector_rules");
    assert_eq!(
        result["recorded_earlier"],
        json!(["other-text", "credential-pattern-http-bearer"])
    );
    assert_eq!(
        result["recorded_later"],
        json!([
            "json-object",
            "potential-credential-field",
            "credential-value-reference"
        ])
    );
    assert!(result.get("observed_earlier_only").is_none());
    assert!(result.get("observed_in_both").is_none());
    assert!(result.get("credential_evidence_changes").is_none());
}

#[test]
fn credential_patterns_from_unknown_text_reopen_as_redacted_evidence() {
    use data_encoding::BASE64URL_NOPAD;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let directory = fixture.0.join("tree");
    fs::create_dir(&directory).unwrap();
    let token = format!(
        "{}.{}.{}",
        BASE64URL_NOPAD.encode(br#"{"alg":"HS256"}"#),
        BASE64URL_NOPAD.encode(br#"{"sub":"SYNTHETIC-PATTERN-CANARY"}"#),
        BASE64URL_NOPAD.encode(&[0x5a; 32])
    );
    let contents = format!(
        "Synthetic entry\nAuthorization: Bearer {token}\nDATABASE_URL=postgres://account-URI-CANARY:URI-CANARY@db.example.invalid:5432/config\n"
    );
    fs::write(directory.join("01-private-name"), contents.as_bytes()).unwrap();
    let mut prefix = contents.into_bytes();
    prefix.resize(ds_discovery::formats::MAX_INPUT + 1, b' ');
    fs::write(directory.join("02-large.env"), prefix).unwrap();
    let snapshot = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args([
            "synthetic-format-tree",
            "2026-03-01T00:00:00Z",
            "--with-headers",
            "--with-profiles",
            "--after-sample",
            "0",
            "--",
        ])
        .arg(&directory)
        .output()
        .unwrap();
    assert!(
        snapshot.status.success() && snapshot.stderr.is_empty(),
        "{snapshot:?}"
    );
    let bytes = snapshot.stdout;
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["schema_version"], 6);
    assert_eq!(value["rule_version"], ds_domain::formats::RULE_VERSION);
    assert_eq!(value["credential_patterns"], "e0");
    assert_eq!(value["credential_value_kinds"], "00");
    assert_eq!(value["prefix_mask"], "0000000000000002");
    assert_eq!(value["filename"]["profiles"], json!([null, "dotenv"]));

    let database = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&database).unwrap();
    let keys = fixture.keys();
    let (db, keys, domain, run) = (
        database.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "patterns",
    );
    let pipe = |args: &[&str], input: &[u8]| {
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
    };
    assert!(pipe(&["put-format", db, keys, domain, run], &bytes)
        .status
        .success());
    let read = cli(&["get-format", db, keys, domain, run]);
    assert!(read.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&read.stdout).unwrap(),
        value
    );
    let list = cli(&["list-formats", db, keys, domain]);
    assert!(list.status.success());
    let page: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(page["runs"][0]["samples_with_credential_patterns"], 1);
    let overview = pipe(&["from-format-snapshot", "overview"], &read.stdout);
    assert!(overview.status.success());
    let view: Value = serde_json::from_slice(&overview.stdout).unwrap();
    assert_eq!(
        view["result"]["synthetic_format_observations"]["by_credential_pattern"],
        json!({"http_bearer":1,"compact_jwt":1,"uri_user_password":1})
    );
    for (label, sample) in [
        ("credential-pattern-http-bearer", Some("sample.00")),
        ("credential-pattern-uri-user-password", Some("sample.00")),
        ("credential-pattern-http-basic", None),
        ("prefix-sample", Some("sample.01")),
    ] {
        let found = pipe(
            &["from-format-snapshot", "find-evidence", label],
            &read.stdout,
        );
        assert!(found.status.success() && found.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&found.stdout).contains("CANARY"));
        let view: Value = serde_json::from_slice(&found.stdout).unwrap();
        let result = &view["result"];
        assert_eq!(result["page"]["incomplete_source_coverage"], true);
        assert_eq!(result["page"]["absence_is_not_proof"], true);
        let items = result["page"]["items"].as_array().unwrap();
        assert_eq!(items.len(), usize::from(sample.is_some()));
        if let Some(sample) = sample {
            assert_eq!(items[0]["id"], sample);
            let observations = result["observations"].as_array().unwrap();
            assert!(observations.iter().all(|obs| obs["subject_id"] == sample));
            assert!(observations.iter().any(|obs| {
                obs["rule_id"]
                    .as_str()
                    .and_then(ds_sdk::FormatEvidence::from_rule_id)
                    == ds_sdk::FormatEvidence::from_label(label)
            }));
        }
    }
    let refused = pipe(
        &["from-format-snapshot", "find-evidence", "sample.00"],
        &read.stdout,
    );
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let coverage = pipe(
        &[
            "from-format-snapshot",
            "credential-coverage",
            "credential-pattern-uri-user-password",
        ],
        &read.stdout,
    );
    assert!(coverage.status.success() && coverage.stderr.is_empty());
    let assessment: Value = serde_json::from_slice(&coverage.stdout).unwrap();
    assert_eq!(
        assessment["result"]["counts"],
        json!({"observed":1,"no_match":0,"unassessed":1})
    );
    assert_eq!(assessment["result"]["samples"][1]["reason"], "prefix_only");
    for data in [
        &bytes,
        &read.stdout,
        &list.stdout,
        &overview.stdout,
        &coverage.stdout,
    ] {
        let output = std::str::from_utf8(data).unwrap();
        for forbidden in [
            token.as_str(),
            "SYNTHETIC-PATTERN-CANARY",
            "URI-CANARY",
            "account-URI-CANARY",
            "db.example.invalid",
            "01-private-name",
            "02-large.env",
        ] {
            assert!(!output.contains(forbidden));
        }
    }
}

#[test]
fn kube_snapshot_replays_the_graph_through_an_encrypted_catalog_copy() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let f = Fixture::new();
    let keys_path = f.keys();
    let db_path = f.0.join("catalog");
    let copy_path = f.0.join("copy");
    for path in [&db_path, &copy_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (keys, db, copy) = (
        keys_path.to_str().unwrap(),
        db_path.to_str().unwrap(),
        copy_path.to_str().unwrap(),
    );
    let domain = "domain.synthetic";
    let at = "2026-03-01T00:00:00Z";
    let run = "report-1";
    let yaml = include_bytes!("../../../fixtures/kubernetes-references-v1.yaml");
    let expected = include_bytes!("../../../fixtures/kubernetes-snapshot-v1.json");
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut process = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        process.stdin.take().unwrap().write_all(bytes).unwrap();
        process.wait_with_output().unwrap()
    };
    let exported = pipe(&["synthetic-kubernetes", at, "snapshot"], yaml);
    assert!(exported.status.success(), "{:?}", exported.stderr);
    assert_eq!(
        serde_json::from_slice::<Value>(&exported.stdout).unwrap(),
        serde_json::from_slice::<Value>(expected).unwrap()
    );
    let wire = exported.stdout;
    for argument in [&["references"][..], &["impact", "asset.1"][..]] {
        let original = pipe(&[&["synthetic-kubernetes", at], argument].concat(), yaml);
        let reopened = pipe(&[&["from-kubernetes-snapshot"], argument].concat(), &wire);
        assert!(original.status.success() && reopened.status.success());
        assert_eq!(original.stdout, reopened.stdout);
    }
    let put = ["put-kubernetes", db, keys, domain, run];
    for bytes in [wire.as_slice(), expected.as_slice()] {
        let result = pipe(&put, bytes);
        assert!(result.status.success(), "{:?}", result.stderr);
        assert_eq!(result.stdout, b"{\"stored\":true}\n");
    }
    let mut conflicting = serde_json::from_slice::<Value>(&wire).unwrap();
    conflicting["skipped_objects"] = json!(2);
    assert_eq!(
        pipe(&put, &serde_json::to_vec(&conflicting).unwrap())
            .status
            .code(),
        Some(1)
    );
    conflicting["workloads"][0]["selectors"][1]["key"] = json!(9);
    let bad = serde_json::to_vec(&conflicting).unwrap();
    assert_eq!(pipe(&put, &bad).status.code(), Some(1));
    assert_eq!(
        pipe(&["from-kubernetes-snapshot", "references"], &bad)
            .status
            .code(),
        Some(1)
    );
    let page = query(&["list-kubernetes", db, keys, domain]);
    assert_eq!(
        page["runs"],
        json!([{
            "run": run, "observed_at": at, "secrets": 3, "workloads": 2, "requests": 7, "skipped_objects": 1
        }])
    );
    assert_eq!(page["next_after"], Value::Null);
    assert_eq!(
        query(&["list-kubernetes", db, keys, domain, run])["runs"],
        json!([])
    );
    assert_eq!(
        query(&["copy", db, keys, domain, copy, keys])["verified"],
        true
    );
    for path in [db, copy] {
        let get = ["get-kubernetes", path, keys, domain, run];
        let read = cli(&get);
        assert!(read.status.success());
        assert_eq!(read.stdout, wire);
        let regular = fs::File::create(f.0.join("regular-output")).unwrap();
        let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(get)
            .stdout(regular)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(1));
    }
}

#[test]
fn ssh_inventory_survives_an_encrypted_catalog_copy() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    const AT: &str = "2026-03-01T00:00:00Z";
    const DOMAIN: &str = "domain.synthetic";
    let pipe = |args: &[&str], body: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(body).unwrap();
        child.wait_with_output().unwrap()
    };
    let clean = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in [
            "SYNTHETIC-CANARY",
            "AAAAC3Nza",
            "synthetic-first-occurrence",
            "command=",
        ] {
            assert!(!text.contains(forbidden));
        }
        output.stdout
    };
    let fixture = Fixture::new();
    let source = fixture.0.join("SYNTHETIC-CANARY");
    let public = include_str!("../../../fixtures/ssh-public-v1.txt");
    let key = public.lines().nth(1).unwrap();
    let capture = format!("{public}restrict,command=\"SYNTHETIC-CANARY\" {key}\n");
    fs::write(&source, &capture).unwrap();
    let snapshot = clean(cli(&[
        "synthetic-ssh-file",
        AT,
        "authorized-keys",
        source.to_str().unwrap(),
        "snapshot",
    ]));
    assert_eq!(
        snapshot,
        clean(pipe(
            &["synthetic-ssh", AT, "authorized-keys", "snapshot"],
            capture.as_bytes()
        ))
    );
    let direct = clean(pipe(
        &[
            "synthetic-ssh",
            AT,
            "authorized-keys",
            "identity",
            "entry.00",
        ],
        capture.as_bytes(),
    ));
    let inventory = clean(pipe(
        &["synthetic-ssh", AT, "authorized-keys", "inventory"],
        capture.as_bytes(),
    ));
    assert_eq!(
        inventory,
        clean(pipe(&["from-ssh-snapshot", "inventory"], &snapshot))
    );
    let graph: serde_json::Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(
        graph["result"]["same_version"],
        serde_json::json!(["entry.01", "entry.02"])
    );
    assert_eq!(graph["result"]["incomplete_source_coverage"], true);

    let db = fixture.0.join("database");
    let backup = fixture.0.join("backup");
    for dir in [&db, &backup] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let keys = fixture.keys();
    let (db, backup, keys) = (
        db.to_str().unwrap(),
        backup.to_str().unwrap(),
        keys.to_str().unwrap(),
    );
    let put = ["put-ssh", db, keys, DOMAIN, "capture"];
    let refused = pipe(&put, capture.as_bytes());
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert!(fs::read_dir(db).unwrap().next().is_none());
    for _ in 0..2 {
        assert_eq!(clean(pipe(&put, &snapshot)), b"{\"stored\":true}\n");
    }
    clean(cli(&["copy", db, keys, DOMAIN, backup, keys]));
    for dir in [db, backup] {
        let saved = clean(cli(&["get-ssh", dir, keys, DOMAIN, "capture"]));
        assert_eq!(saved, snapshot);
        assert_eq!(
            direct,
            clean(pipe(&["from-ssh-snapshot", "identity", "entry.00"], &saved))
        );
        let page: serde_json::Value =
            serde_json::from_slice(&clean(cli(&["list-ssh", dir, keys, DOMAIN]))).unwrap();
        assert_eq!(page["runs"][0]["entries"], 3);
        assert_eq!(page["runs"][0]["distinct_public_keys"], 1);
    }
}

#[test]
fn metadata_only_synthetic_scan() {
    let f = Fixture::new();
    fs::write(f.0.join(".env"), "SYNTHETIC-CANARY-NOT-A-SECRET").unwrap();
    fs::write(f.0.join("sample.kdbx"), b"synthetic").unwrap();
    fs::write(f.0.join("ordinary.txt"), b"synthetic").unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("scan")
        .arg(&f.0)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: ds_domain::ScanReport = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report.candidates.len(), 3);
    assert_eq!(report.schema_version, 2);
    assert_eq!(report.regular_file_visits, 3);
    assert_eq!(report.unmatched_regular_file_visits, 1);
    assert!(report.candidates.iter().any(|c| c.profile_id == "dotenv"));
    assert!(report.candidates.iter().any(|c| {
        c.profile_id == "unprofiled-file" && c.evidence == ds_domain::Evidence::MetadataOnly
    }));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("SYNTHETIC-CANARY"));
}
#[test]
fn symlink_refused_and_budget_visible() {
    let f = Fixture::new();
    std::os::unix::fs::symlink(&f.0, f.0.join("loop")).unwrap();
    fs::write(f.0.join("a.env"), b"synthetic").unwrap();
    let run = |limited: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
        cmd.arg("scan");
        if limited {
            cmd.args(["--max-entries", "1"]);
        }
        let out = cmd.arg(&f.0).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<ds_domain::ScanReport>(&out.stdout).unwrap()
    };
    assert!(run(false)
        .skipped
        .contains_key(&ds_domain::SkipReason::Symlink));
    assert!(run(true)
        .skipped
        .contains_key(&ds_domain::SkipReason::BudgetExhausted));
}

#[test]
fn synthetic_file_classifier_confines_input_and_redacts_hints() {
    use std::{
        ffi::CString,
        io::Write,
        os::unix::{ffi::OsStrExt, fs::symlink},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let source = fixture.0.join("source");
    fs::create_dir(&source).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"synthetic-path-canary-\xff");
    let sample = source.join(name);
    let mut data = br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#.to_vec();
    data.resize(8192, b' ');
    fs::write(&sample, &data).unwrap();

    let inspect = |path: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .current_dir(&source)
            .arg("synthetic-format-file")
            .arg(path)
            .args(args)
            .output()
            .unwrap()
    };
    for path in [&sample, Path::new(name)] {
        let out = inspect(path, &[]);
        assert!(out.status.success(), "{:?}", out.stderr);
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(
            !text.contains("synthetic-path-canary") && !text.contains("SYNTHETIC-CONTENT-CANARY")
        );
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["hint"]["format"], "json_object");
        assert_eq!(value["hint"]["potential_credential_field"], true);
        assert_eq!(
            value["hint"]["credential_value_kinds"],
            serde_json::json!(["literal"])
        );
    }
    let snapshot = inspect(&sample, &["--snapshot", "2026-03-01T00:00:00Z"]);
    assert!(snapshot.status.success(), "{:?}", snapshot.stderr);
    let typed: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(typed["samples"], serde_json::json!([["json_object", true]]));
    let mut reader = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["from-format-snapshot", "catalog"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    reader
        .stdin
        .take()
        .unwrap()
        .write_all(&snapshot.stdout)
        .unwrap();
    let catalog = reader.wait_with_output().unwrap();
    assert!(catalog.status.success(), "{:?}", catalog.stderr);
    let typed: serde_json::Value = serde_json::from_slice(&catalog.stdout).unwrap();
    let rule = ds_domain::formats::FormatEvidence::PotentialCredentialField.rule_id();
    assert!(typed["result"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| { entry["subject_id"] == "sample.00" && entry["rule_id"] == rule }));
    for output in [catalog.stdout, snapshot.stdout] {
        let text = std::str::from_utf8(&output).unwrap();
        assert!(
            !text.contains("synthetic-path-canary") && !text.contains("SYNTHETIC-CONTENT-CANARY")
        );
    }
    let invalid_time = inspect(&sample, &["--snapshot", "invalid"]);
    assert_eq!(invalid_time.status.code(), Some(1));
    assert!(invalid_time.stdout.is_empty());

    let oversized = source.join("oversized");
    data.push(b' ');
    fs::write(&oversized, data).unwrap();
    let symlink_file = source.join("symlink");
    symlink(&sample, &symlink_file).unwrap();
    let symlink_dir = fixture.0.join("directory-link");
    symlink(&source, &symlink_dir).unwrap();
    let linked_original = source.join("linked-original");
    fs::write(&linked_original, b"synthetic alias fixture").unwrap();
    let hardlink = source.join("hardlink");
    fs::hard_link(&linked_original, &hardlink).unwrap();
    let fifo = source.join("fifo");
    let c_path = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: create one named pipe in the synthetic test directory without opening it.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    for excluded in [
        source.clone(),
        oversized,
        symlink_file,
        symlink_dir.join(name),
        hardlink,
        linked_original,
        fifo,
        source.join("absent"),
        PathBuf::from("../source").join(name),
    ] {
        let out = inspect(&excluded, &[]);
        assert_eq!(out.status.code(), Some(1), "{excluded:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"format_input_refused\"}\n");
    }
}

#[test]
fn identity_view_replays_workload_references_at_independent_cutoffs() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let f = Fixture::new();
    let keys_path = f.keys();
    let catalog_path = f.0.join("catalog");
    let copy_path = f.0.join("copy");
    let source = f.0.join("source");
    for path in [&catalog_path, &copy_path, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(source.join("a-CANARY.env"), []).unwrap();
    fs::write(source.join("z-unassigned.env"), []).unwrap();
    let keys = keys_path.to_str().unwrap();
    let catalog = catalog_path.to_str().unwrap();
    let copy = copy_path.to_str().unwrap();
    let scope = source.to_str().unwrap();
    let domain = "domain.synthetic";
    let start = "2099-01-01T00:00:00Z";
    let middle = "2099-01-02T00:00:00Z";
    let end = "2099-01-03T00:00:00Z";
    let later = "2099-01-04T00:00:00Z";
    for (run, event, version) in [("first", "1", "5"), ("second", "2", "8")] {
        query(&[
            "scan",
            "--summary",
            "--save",
            catalog,
            keys,
            domain,
            run,
            scope,
        ]);
        query(&[
            "assign",
            catalog,
            keys,
            domain,
            run,
            "occ.00000",
            event,
            "0",
            "7",
            version,
            start,
        ]);
    }
    let pipe = |args: &[&str], value: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(value).unwrap())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success() && out.stderr.is_empty(),
            "{:?}",
            out.stderr
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let attach = |run, declarations: Value| {
        let wire = pipe(
            &["lineage-snapshot", catalog, keys, domain, run],
            &declarations,
        );
        for _ in 0..2 {
            assert_eq!(
                pipe(&["put-lineage", catalog, keys, domain, run], &wire),
                json!({"stored":true})
            );
        }
        wire
    };
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let observation = ns("2099-02-01T00:00:00Z");
    let first = attach(
        "first",
        json!([
            {"workload":7,"occurrence":0,"observed_ns":observation,"valid_from_ns":ns(start),"valid_to_ns":ns(end)},
            {"workload":8,"occurrence":0,"observed_ns":observation,"valid_from_ns":ns(later)},
            {"workload":9,"occurrence":1,"observed_ns":observation,"valid_from_ns":ns(start)}
        ]),
    );
    let impact = |dir: &str, at: &str, options: &[&str], root: &str| {
        let mut args = vec![
            "identity-view",
            dir,
            keys,
            domain,
            "7",
            at,
            "--through",
            "2",
        ];
        args.extend_from_slice(options);
        args.extend(["impact", root]);
        let value = query(&args);
        assert!(!value.to_string().contains("CANARY"));
        value
    };
    let workloads = |value: &Value| -> Vec<String> {
        value["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str().unwrap();
                if id.starts_with("workload.") {
                    assert_eq!(row["confirmed_path_found"], false);
                    Some(id.into())
                } else {
                    None
                }
            })
            .collect()
    };
    let impact_diff = |dir: &str, from: &str, to: &str, options: &[&str]| {
        let mut args = vec!["identity-impact-diff", dir, keys, domain, "7", from, to];
        args.extend_from_slice(options);
        let answer = query(&args);
        assert!(!answer.to_string().contains("CANARY"));
        answer
    };
    let comparison_snapshot = |dir: &str, from: &str, to: &str, options: &[&str]| {
        let mut args = vec![
            "identity-comparison-snapshot",
            dir,
            keys,
            domain,
            "7",
            from,
            to,
        ];
        args.extend_from_slice(options);
        let snapshot = query(&args);
        for marker in [
            "CANARY",
            "size_bytes",
            "location_tag",
            "\"run\"",
            "\"snapshot_id\"",
        ] {
            assert!(!snapshot.to_string().contains(marker));
        }
        snapshot
    };
    let compare_snapshot = |snapshot: &Value, direct: &Value| {
        let reopened = pipe(&["from-identity-comparison-snapshot"], snapshot);
        let result = &reopened["result"];
        assert_eq!(reopened["synthetic"], true);
        assert_eq!(result["changes"], direct["result"]["changes"]);
        assert_eq!(
            result["assertion_changes"],
            direct["result"]["assertion_changes"]
        );
        assert_eq!(
            result["comparison_complete"],
            direct["result"]["comparison_complete"]
        );
        for endpoint in ["before", "after"] {
            assert_eq!(
                result[endpoint]["impact"],
                direct["result"][endpoint]["impact"]
            );
            for key in [
                "asset",
                "effective_ns",
                "through",
                "references_through",
                "next_after",
            ] {
                assert_eq!(
                    result[endpoint]["context"][key],
                    direct["result"][endpoint]["identity_view"][key]
                );
            }
        }
    };
    let pinned = impact(catalog, middle, &["--with-references"], "asset.7");
    let export = |dir: &str, at: &str, options: &[&str]| {
        let mut args = vec![
            "identity-snapshot",
            dir,
            keys,
            domain,
            "7",
            at,
            "--through",
            "2",
        ];
        args.extend_from_slice(options);
        query(&args)
    };
    let exported = export(catalog, middle, &["--with-references"]);
    assert_eq!(exported["context"]["references_through"], 1);
    for marker in [
        "CANARY",
        "size_bytes",
        "path_hex",
        "location_tag",
        "\"run\"",
        "\"snapshot_id\"",
    ] {
        assert!(!exported.to_string().contains(marker));
    }
    let references = exported["references"][0]["declarations"]
        .as_array()
        .unwrap();
    assert_eq!(references.len(), 1);
    assert_eq!(references[0]["workload"], 7);
    assert_eq!(references[0]["occurrence"], 0);
    let reopened = pipe(&["from-identity-snapshot", "impact", "asset.7"], &exported);
    assert_eq!(reopened["result"], pinned["result"]);
    assert_eq!(reopened["identity_snapshot"], exported["context"]);
    assert_eq!(reopened["synthetic"], true);
    let plain_snapshot = export(catalog, middle, &[]);
    let reopened = pipe(
        &["from-identity-snapshot", "impact", "asset.7"],
        &plain_snapshot,
    );
    assert_eq!(
        reopened["result"],
        impact(catalog, middle, &[], "asset.7")["result"]
    );
    let regular_output = f.0.join("redirected");
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["identity-snapshot", catalog, keys, domain, "7", middle])
        .stdin(Stdio::null())
        .stdout(fs::File::create(&regular_output).unwrap())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(fs::metadata(&regular_output).unwrap().len(), 0);
    for options in [
        &["identity-snapshot", catalog, keys, "lab", "7", middle][..],
        &[
            "identity-snapshot",
            catalog,
            keys,
            domain,
            "7",
            middle,
            "--with-reviews",
        ],
    ] {
        let refused = cli(options);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    let original_diff = impact_diff(catalog, middle, later, &["--with-references"]);
    let original_bundle = comparison_snapshot(catalog, middle, later, &["--with-references"]);
    compare_snapshot(&original_bundle, &original_diff);
    assert_eq!(pinned["synthetic"], true);
    assert_eq!(pinned["identity_view"]["references_through"], 1);
    assert_eq!(workloads(&pinned), ["workload.1.7"]);
    attach(
        "second",
        json!([
            {"workload":7,"occurrence":0,"observed_ns":observation,"valid_from_ns":ns(start)}
        ]),
    );
    assert_eq!(
        impact(catalog, middle, &["--references-through", "1"], "asset.7"),
        pinned
    );
    let current = impact(catalog, middle, &["--with-references"], "asset.7");
    assert_eq!(current["identity_view"]["references_through"], 2);
    assert_eq!(workloads(&current), ["workload.1.7", "workload.2.7"]);
    query(&[
        "annotate",
        catalog,
        keys,
        domain,
        "first",
        "occ.00000",
        "1",
        "0",
        "16",
        "test",
        "reviewed",
        start,
    ]);
    let with_locations = impact(
        catalog,
        middle,
        &[
            "--compare-locations",
            "second",
            "--with-references",
            "--with-reviews",
        ],
        "asset.7",
    );
    assert_eq!(with_locations["result"], current["result"]);
    assert_eq!(with_locations["identity_view"]["references_through"], 2);
    assert_eq!(with_locations["identity_view"]["reviews_through"], 1);
    let members = with_locations["identity_view"]["members"]
        .as_array()
        .unwrap();
    assert_eq!(members[0]["location"]["status"], "reobserved");
    assert_eq!(members[1]["location"]["status"], "target_not_later");
    assert_eq!(members[0]["review"]["event_id"], 1);
    assert_eq!(members[1]["review"]["carried_from_another_scan"], true);
    let live_diff = impact_diff(catalog, middle, later, &["--with-references"]);
    assert_eq!(live_diff["synthetic"], true);
    let result = &live_diff["result"];
    assert_eq!(result["comparison_complete"], true);
    assert_eq!(result["before"]["impact"], current["result"]);
    assert_eq!(
        result["after"]["impact"],
        impact(catalog, later, &["--with-references"], "asset.7")["result"]
    );
    assert_eq!(
        result["changes"],
        json!({"gained":["workload.1.8"], "lost":["workload.1.7"], "changed":[]})
    );
    assert_ne!(
        result["before"]["impact"],
        original_diff["result"]["before"]["impact"]
    );
    assert_eq!(
        impact_diff(
            catalog,
            middle,
            later,
            &["--through", "2", "--references-through", "1"]
        ),
        original_diff
    );
    assert_eq!(
        workloads(&impact(
            catalog,
            middle,
            &["--with-references"],
            "version.7.5"
        )),
        ["workload.1.7"]
    );
    assert_eq!(
        workloads(&impact(catalog, end, &["--with-references"], "asset.7")),
        ["workload.2.7"]
    );
    assert_eq!(
        workloads(&impact(catalog, later, &["--with-references"], "asset.7")),
        ["workload.1.8", "workload.2.7"]
    );
    assert!(workloads(&impact(
        catalog,
        middle,
        &["--references-through", "0"],
        "asset.7"
    ))
    .is_empty());
    let ordinary = impact(catalog, middle, &[], "asset.7");
    assert_eq!(ordinary["synthetic"], false);
    assert!(ordinary["identity_view"]
        .get("references_through")
        .is_none());
    assert!(workloads(&ordinary).is_empty());
    let invalid = cli(&[
        "identity-view",
        catalog,
        keys,
        domain,
        "7",
        middle,
        "--references-through",
        "3",
        "overview",
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    for (from, to, options) in [
        (end, end, &[][..]),
        (later, middle, &[][..]),
        (middle, later, &["--after", "0"]),
        (middle, later, &["--references-through", "3"]),
    ] {
        let mut args = vec!["identity-impact-diff", catalog, keys, domain, "7", from, to];
        args.extend_from_slice(options);
        let invalid = cli(&args);
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
    }

    let from_empty = impact_diff(catalog, "2098-12-31T23:59:59Z", start, &[]);
    let result = &from_empty["result"];
    assert_eq!(from_empty["synthetic"], false);
    assert_eq!(result["comparison_complete"], true);
    assert_eq!(
        result["before"]["impact"]["incomplete_source_coverage"],
        true
    );
    assert_eq!(
        result["changes"]["gained"],
        json!(["occ.1.00000", "occ.2.00000", "version.7.5", "version.7.8"])
    );
    query(&[
        "assign",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        "3",
        "2",
        "0",
        "0",
        end,
    ]);
    let withdrawal = impact_diff(catalog, middle, end, &["--references-through", "2"]);
    let result = &withdrawal["result"];
    for endpoint in ["before", "after"] {
        assert_eq!(result[endpoint]["identity_view"]["through"], 3);
        assert_eq!(result[endpoint]["identity_view"]["references_through"], 2);
    }
    assert_eq!(
        result["changes"]["lost"],
        json!(["occ.2.00000", "version.7.8", "workload.1.7", "workload.2.7"])
    );
    assert_eq!(result["after"]["impact"]["absence_is_not_proof"], true);
    let bundle = comparison_snapshot(
        catalog,
        middle,
        end,
        &["--references-through", "2", "--with-membership-decisions"],
    );
    assert_eq!(bundle["schema_version"], 5);
    let decisions = pipe(
        &["from-identity-comparison-snapshot", "membership-decisions"],
        &bundle,
    );
    assert_eq!(decisions["result"]["items"].as_array().unwrap().len(), 1);
    let exit = &decisions["result"]["items"][0];
    assert_eq!(exit["capture"], 2);
    assert_eq!(exit["absent_at"], "later");
    assert_eq!(exit["receipt"]["event"], 3);
    assert_eq!(exit["receipt"]["asset"], 0);
    let workloads = pipe(&["from-identity-comparison-snapshot", "workloads"], &bundle);
    let rows = workloads["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["workload_id"], "workload.1.7");
    let expiration = &rows[0]["reference_changes"][0];
    assert_eq!(expiration["boundary"]["kind"], "ended");
    assert_eq!(
        expiration["boundary"]["effective_at"],
        "2099-01-03T00:00:00+00:00"
    );
    assert!(expiration.get("membership").is_none());
    assert_eq!(rows[1]["workload_id"], "workload.2.7");
    let withdrawal = &rows[1]["reference_changes"][0];
    assert!(withdrawal.get("boundary").is_none());
    assert_eq!(withdrawal["membership"]["kind"], "left");
    assert_eq!(
        withdrawal["membership"]["before"]["version_id"],
        "version.7.8"
    );
    assert!(withdrawal["membership"]["after"].is_null());
    assert_eq!(&withdrawal["membership"]["outside_membership"], exit);

    for ordinal in 0..254 {
        fs::write(source.join(format!("extra-{ordinal:03}.env")), []).unwrap();
    }
    query(&[
        "scan",
        "--summary",
        "--save",
        catalog,
        keys,
        domain,
        "crowded",
        scope,
    ]);
    for ordinal in 0..33 {
        query(&[
            "assign",
            catalog,
            keys,
            domain,
            "crowded",
            &format!("occ.{ordinal:05}"),
            &(ordinal + 4).to_string(),
            "0",
            "7",
            "5",
            later,
        ]);
    }
    let next_day = "2099-01-05T00:00:00Z";
    attach(
        "crowded",
        json!([
            {"workload":4,"occurrence":0,"observed_ns":observation,"valid_from_ns":ns(later)},
            {"workload":4,"occurrence":32,"observed_ns":observation,"valid_from_ns":ns(later)},
            {"workload":5,"occurrence":32,"observed_ns":observation,"valid_from_ns":ns(later)},
            {"workload":6,"occurrence":32,"observed_ns":observation,"valid_from_ns":ns(later),"valid_to_ns":ns(next_day)}
        ]),
    );
    let across_pages = impact_diff(catalog, middle, later, &["--with-references"]);
    let result = &across_pages["result"];
    assert_eq!(result["comparison_complete"], true);
    assert!(result["after"]["identity_view"]["next_after"].is_null());
    assert_eq!(
        result["after"]["identity_view"]["members"]
            .as_array()
            .unwrap()
            .len(),
        34
    );
    let reached = result["after"]["impact"]["reached"].as_array().unwrap();
    for id in [
        "version.7.5",
        "workload.3.4",
        "workload.3.5",
        "workload.3.6",
    ] {
        let matches: Vec<_> = reached.iter().filter(|row| row["id"] == id).collect();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0]["confirmed_path_found"], false);
    }
    let links = result["after"]["impact"]["links"].as_array().unwrap();
    for id in ["reference.3.4.00000", "reference.3.4.00032"] {
        assert!(links.iter().any(|link| link["relationship_id"] == id));
    }
    let expiration = impact_diff(
        catalog,
        later,
        next_day,
        &["--through", "36", "--with-references"],
    );
    assert_eq!(
        expiration["result"]["changes"],
        json!({"gained":[], "lost":["workload.3.6"], "changed":[]})
    );
    let assertions = expiration["result"]["assertion_changes"]
        .as_array()
        .unwrap();
    assert!(assertions.iter().any(|change| {
        change["kind"] == "earlier_only"
            && change["relation"] == "REFERENCES"
            && change["from_id"] == "workload.3.6"
            && change["after"] == json!([])
    }));
    let bundle = comparison_snapshot(
        catalog,
        later,
        next_day,
        &["--through", "36", "--with-references"],
    );
    let expired = pipe(
        &[
            "from-identity-comparison-snapshot",
            "assertion",
            "reference.3.6.00032",
        ],
        &bundle,
    );
    let details = &expired["result"];
    let evidence = &details["before"]["evidence"];
    assert_eq!(
        evidence["relationship"]["valid_to"],
        "2099-01-05T00:00:00+00:00"
    );
    assert_eq!(evidence["observations"].as_array().unwrap().len(), 2);
    assert!(details["before"]["context"]["next_after"].is_null());
    assert!(details["after"]["evidence"].is_null());
    let path = pipe(
        &["from-identity-comparison-snapshot", "path", "workload.3.6"],
        &bundle,
    );
    let path = &path["result"];
    assert_eq!(path["root"], "asset.7");
    let steps = path["before"]["shortest"]["steps"].as_array().unwrap();
    assert_eq!(
        steps
            .iter()
            .map(|step| step["to_id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["version.7.5", "occ.3.00032", "workload.3.6"]
    );
    assert_eq!(steps[2]["link"]["relationship_id"], "reference.3.6.00032");
    assert_eq!(path["before"]["shortest"]["confirmed"], false);
    assert!(path["before"]["shortest_confirmed"].is_null());
    assert!(path["after"]["shortest"].is_null());
    let workloads = pipe(&["from-identity-comparison-snapshot", "workloads"], &bundle);
    let rows = workloads["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["workload_id"], "workload.3.6");
    assert_eq!(rows[0]["kind"], "earlier_only");
    assert_eq!(
        rows[0]["before"]["references"][0]["membership_id"],
        "membership.occurrence.36"
    );
    assert_eq!(rows[0]["after"]["versions"], json!([]));
    assert_eq!(rows[0]["reference_changes"][0]["boundary"]["kind"], "ended");
    assert!(rows[0]["reference_changes"][0].get("membership").is_none());

    for ordinal in 33..256 {
        query(&[
            "assign",
            catalog,
            keys,
            domain,
            "crowded",
            &format!("occ.{ordinal:05}"),
            &(ordinal + 4).to_string(),
            "0",
            "7",
            "5",
            next_day,
        ]);
    }
    let partial = impact_diff(
        catalog,
        later,
        next_day,
        &[
            "--with-references",
            "--reviews-through",
            "0",
            "--formats-through",
            "0",
        ],
    );
    assert_eq!(
        partial["result"]["before"]["identity_view"]["next_after"],
        Value::Null
    );
    assert_eq!(
        partial["result"]["after"]["identity_view"]["next_after"],
        258
    );
    assert_eq!(
        partial["result"]["after"]["identity_view"]["members"]
            .as_array()
            .unwrap()
            .len(),
        256
    );
    assert_eq!(partial["result"]["comparison_complete"], false);
    assert_eq!(partial["result"]["changes"], Value::Null);
    assert_eq!(partial["result"]["assertion_changes"], Value::Null);
    assert_eq!(partial["result"]["review_changes"], Value::Null);
    assert_eq!(
        partial["result"]["format_evidence"],
        json!({"through":0,"changes":null})
    );
    let partial_bundle = comparison_snapshot(
        catalog,
        later,
        next_day,
        &[
            "--with-references",
            "--formats-through",
            "0",
            "--with-membership-decisions",
        ],
    );
    let partial_workloads = pipe(
        &[
            "from-identity-comparison-snapshot",
            "workloads",
            "--evidence",
            "json-object",
        ],
        &partial_bundle,
    );
    assert!(partial_bundle["membership_decisions"]["items"].is_null());
    let report = &partial_workloads["result"];
    assert_eq!(report["items"], Value::Null);
    assert!(report["after"]["context"]["next_after"].is_number());
    assert_eq!(
        report["evidence"],
        json!({"label":"json-object","formats_through":0})
    );
    let reopened = pipe(&["from-identity-comparison-snapshot"], &partial_bundle);
    assert_eq!(
        reopened["result"]["format_evidence"],
        partial["result"]["format_evidence"]
    );
    assert_eq!(
        pipe(
            &[
                "put-identity-comparison",
                catalog,
                keys,
                domain,
                "partial-format-pair"
            ],
            &partial_bundle,
        ),
        json!({"stored":true})
    );
    let at_cap = impact_diff(
        catalog,
        later,
        next_day,
        &["--through", "258", "--with-references"],
    );
    assert_eq!(at_cap["result"]["comparison_complete"], true);
    assert!(at_cap["result"]["after"]["identity_view"]["next_after"].is_null());
    let full_bundle = comparison_snapshot(
        catalog,
        later,
        next_day,
        &["--through", "258", "--with-references"],
    );
    assert_eq!(full_bundle["after"].as_array().unwrap().len(), 8);
    compare_snapshot(&full_bundle, &at_cap);
    assert_eq!(
        pipe(
            &[
                "put-identity-comparison",
                catalog,
                keys,
                domain,
                "stored-pair"
            ],
            &full_bundle
        ),
        json!({"stored":true})
    );
    let stored = query(&[
        "get-identity-comparison",
        catalog,
        keys,
        domain,
        "stored-pair",
    ]);
    assert_eq!(stored, full_bundle);
    compare_snapshot(&stored, &at_cap);
    let list = query(&[
        "list-identity-comparisons",
        catalog,
        keys,
        domain,
        "partial-format-pair",
    ]);
    assert_eq!(list["runs"][0]["run"], "stored-pair");
    assert_eq!(list["runs"][0]["membership_pages_complete"], true);
    let mut broken = full_bundle;
    broken["after"][7]["captures"] = json!([]);
    broken["after"][7]["references"] = json!([]);
    assert!(
        ds_domain::identity_lineage::snapshot::comparison::ComparisonSnapshot::decode(
            &serde_json::to_vec(&broken).unwrap(),
        )
        .is_none()
    );
    let partial_plain = comparison_snapshot(catalog, later, next_day, &["--with-references"]);
    assert_eq!(partial_plain["after"][7]["context"]["next_after"], 258);
    compare_snapshot(&partial_plain, &partial);
    let without_references = impact_diff(catalog, later, next_day, &[]);
    let result = &without_references["result"];
    assert_eq!(result["comparison_complete"], true);
    assert_eq!(result["changes"]["gained"].as_array().unwrap().len(), 223);
    assert_eq!(result["changes"]["lost"], json!([]));
    assert_eq!(
        impact_diff(
            catalog,
            later,
            next_day,
            &["--through", "36", "--references-through", "3"]
        ),
        expiration
    );

    query(&["copy", catalog, keys, domain, copy, keys]);
    let restored = query(&[
        "get-identity-comparison",
        copy,
        keys,
        domain,
        "partial-format-pair",
    ]);
    assert_eq!(restored, partial_bundle);
    let replayed = pipe(&["from-identity-comparison-snapshot"], &restored);
    assert_eq!(
        replayed["result"]["format_evidence"],
        json!({"through":0,"changes":null})
    );
    assert_eq!(replayed["result"]["assertion_changes"], Value::Null);
    let details = pipe(
        &[
            "from-identity-comparison-snapshot",
            "assertion",
            "membership.occurrence.4",
        ],
        &restored,
    );
    assert_eq!(details["result"]["after"]["context"]["next_after"], 258);
    assert_eq!(
        details["result"]["after"]["evidence"]["relationship"]["id"],
        "membership.occurrence.4"
    );
    let path = pipe(
        &["from-identity-comparison-snapshot", "path", "workload.3.4"],
        &restored,
    );
    let after = &path["result"]["after"];
    assert_eq!(after["context"]["next_after"], 258);
    assert_eq!(after["shortest"]["steps"][2]["to_id"], "workload.3.4");
    assert_eq!(after["incomplete_source_coverage"], true);
    let workloads = pipe(
        &["from-identity-comparison-snapshot", "workloads"],
        &restored,
    );
    assert!(workloads["result"]["items"].is_null());
    assert_eq!(workloads["result"]["after"]["context"]["next_after"], 258);
    assert_eq!(
        impact(copy, middle, &["--references-through", "1"], "asset.7"),
        pinned
    );
    assert_eq!(query(&["get-lineage", copy, keys, domain, "first"]), first);
    assert_eq!(
        export(copy, middle, &["--references-through", "1"]),
        exported
    );
    assert_eq!(
        comparison_snapshot(
            copy,
            middle,
            later,
            &["--through", "2", "--references-through", "1"]
        ),
        original_bundle
    );
    assert_eq!(
        impact_diff(
            copy,
            middle,
            later,
            &["--through", "2", "--references-through", "1"]
        ),
        original_diff
    );
    let transition = "2099-01-04T12:00:00Z";
    query(&[
        "assign",
        copy,
        keys,
        domain,
        "crowded",
        "occ.00032",
        "400",
        "36",
        "7",
        "9",
        transition,
    ]);
    let bundle = comparison_snapshot(copy, later, transition, &["--with-references"]);
    let workloads = pipe(&["from-identity-comparison-snapshot", "workloads"], &bundle);
    let rows = workloads["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let retained = &rows[0];
    assert_eq!(retained["workload_id"], "workload.3.4");
    assert_eq!(retained["kind"], "versions_changed");
    assert_eq!(retained["before"]["versions"], json!(["version.7.5"]));
    assert_eq!(
        retained["after"]["versions"],
        json!(["version.7.5", "version.7.9"])
    );
    assert_eq!(
        retained["after"]["references"][1]["occurrence_id"],
        "occ.3.00032"
    );
    assert_eq!(retained["reference_changes"].as_array().unwrap().len(), 1);
    let transition = &retained["reference_changes"][0];
    assert_eq!(transition["reference_id"], "reference.3.4.00032");
    assert_eq!(transition["membership"]["kind"], "version_changed");
    assert_eq!(
        transition["membership"]["after"]["version_id"],
        "version.7.9"
    );
    assert!(transition.get("boundary").is_none());
    let remaining = pipe(
        &[
            "from-identity-comparison-snapshot",
            "workloads",
            "workload.3.4",
        ],
        &bundle,
    );
    assert_eq!(remaining["result"]["items"].as_array().unwrap(), &rows[1..]);
}

#[test]
fn portable_workload_lineage_preserves_temporal_boundaries_and_sqlcipher_projection() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{:?}", out.stderr);
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let bytes = include_bytes!("../../../fixtures/scan-lineage-v1.json");
    for (time, expected) in [
        ("2023-11-14T22:13:21Z", None),
        ("2023-11-14T22:13:23Z", Some("reference.7.00000")),
        ("2023-11-14T22:13:25Z", Some("reference.9.00000")),
    ] {
        let answer = pipe(
            &[
                "from-lineage-snapshot",
                "lineage",
                "occ.00000",
                "--as-of",
                time,
            ],
            bytes,
        );
        assert_eq!(answer["synthetic"], true);
        assert_eq!(answer["result"]["incomplete_source_coverage"], true);
        let ids: Vec<_> = answer["result"]["links"]
            .as_array()
            .unwrap()
            .iter()
            .map(|link| link["relationship_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, expected.into_iter().collect::<Vec<_>>());
    }

    let f = Fixture::new();
    let source = f.0.join("source");
    let db = f.0.join("db");
    fs::create_dir(&source).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    fs::write(source.join("SYNTHETIC-CANARY.env"), b"synthetic fixture").unwrap();
    let keys = f.keys();
    let selection = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "recorded",
    ];
    let mut scan = vec!["scan", "--summary", "--save"];
    scan.extend(selection);
    scan.push(source.to_str().unwrap());
    assert!(cli(&scan).status.success());
    let mut get = vec!["snapshot"];
    get.extend(selection);
    let scanned = cli(&get);
    assert!(scanned.status.success());
    let scanned: serde_json::Value = serde_json::from_slice(&scanned.stdout).unwrap();
    let end = scanned["completed_ns"].as_i64().unwrap();
    let declarations =
        serde_json::json!([{"workload":1,"occurrence":0,"observed_ns":end,"valid_from_ns":end}]);
    let mut export = vec!["lineage-snapshot"];
    export.extend(selection);
    let projection = pipe(&export, &serde_json::to_vec(&declarations).unwrap());
    assert_eq!(projection["scan"], scanned);
    assert_eq!(projection["references"], declarations);
    let wire = serde_json::to_string(&projection).unwrap();
    assert!(!wire.contains("SYNTHETIC-CANARY"));
    let mut put_lineage = vec!["put-lineage"];
    put_lineage.extend(selection);
    let mut get_lineage = vec!["get-lineage"];
    get_lineage.extend(selection);
    assert_eq!(cli(&get_lineage).status.code(), Some(1));
    // The persistent writer requires an anonymous pipe even for valid bytes.
    let request = f.0.join("request");
    fs::write(&request, &wire).unwrap();
    let file_input = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(&put_lineage)
        .stdin(fs::File::open(request).unwrap())
        .output()
        .unwrap();
    assert_eq!(file_input.status.code(), Some(1));
    assert!(file_input.stdout.is_empty());
    assert_eq!(cli(&get_lineage).status.code(), Some(1));
    for _ in 0..2 {
        assert_eq!(
            pipe(&put_lineage, wire.as_bytes()),
            serde_json::json!({"stored":true})
        );
    }
    let mut conflict = projection.clone();
    conflict["references"][0]["workload"] = serde_json::json!(12);
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(&put_lineage)
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&conflict).unwrap())
        .unwrap();
    let refused = child.wait_with_output().unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    let saved = cli(&get_lineage);
    assert!(saved.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&saved.stdout).unwrap(),
        projection
    );

    let restore = f.0.join("restore");
    let restore_keys = f.0.join("restore-keys");
    for dir in [&restore, &restore_keys] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    assert!(cli(&["init-key", restore_keys.to_str().unwrap()])
        .status
        .success());
    assert!(cli(&[
        "copy",
        selection[0],
        selection[1],
        selection[2],
        restore.to_str().unwrap(),
        restore_keys.to_str().unwrap()
    ])
    .status
    .success());
    let restored = cli(&[
        "get-lineage",
        restore.to_str().unwrap(),
        restore_keys.to_str().unwrap(),
        selection[2],
        selection[3],
    ]);
    assert!(restored.status.success());
    assert_eq!(restored.stdout, saved.stdout);
    let answer = pipe(
        &["from-lineage-snapshot", "impact", "occ.00000"],
        &restored.stdout,
    );
    assert!(answer["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| { entry["id"] == "workload.1" && entry["confirmed_path_found"] == false }));
    let original = cli(&get);
    assert!(original.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&original.stdout).unwrap(),
        scanned
    );
}

#[test]
fn profiles_are_visible_without_scanning() {
    use sha2::{Digest, Sha256};
    let json = query(&["profiles"]);
    assert_eq!(
        json["registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(json["content_parsers_enabled"], false);
    assert!(json["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["id"] == "keepass"));
    // Frozen listings of the earlier rules, including their order.
    for (version, hash) in [
        (
            "2",
            "bbc3c2ed21199230dee58570db6938c1d87afb6608cdb11057d3d40c5ed24b37",
        ),
        (
            "3",
            "bc63cbcb2c87323604075fefda73666acd8ad64906f2fb3fd488a43fa8d6eae2",
        ),
        (
            "4",
            "8285f93b2b855585556fdec2ad8f621c83736585dee028817c4c61732dd540a9",
        ),
    ] {
        let legacy = cli(&["profiles", "--profile-registry", version]);
        assert!(legacy.status.success());
        assert_eq!(format!("{:x}", Sha256::digest(legacy.stdout)), hash);
    }
    let inventory = query(&["profiles", "--profile-registry", "4"]);
    assert_eq!(inventory["registry_version"], 4);
    let rule = serde_json::json!({"match":"extension_in","pattern":{"directory":"ssh/ssh_config.d","extension":"conf"}});
    let has_rule = |view: &serde_json::Value| {
        view["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "ssh-config")
            .unwrap()["patterns"]
            .as_array()
            .unwrap()
            .contains(&rule)
    };
    assert!(has_rule(&json));
    assert!(!has_rule(&inventory));
    assert!(inventory["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|profile| profile["id"] == "unprofiled-file"));
    let unsupported = (ds_domain::PROFILE_REGISTRY_VERSION + 1).to_string();
    for version in ["1", &unsupported, "synthetic-unknown"] {
        assert!(!cli(&["profiles", "--profile-registry", version])
            .status
            .success());
    }
}

#[test]
fn scanner_and_sealed_content_worker_pin_filename_rules_independently_of_format() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let root = f.0.join("scope");
    let catalog = f.0.join("db");
    for dir in [&root, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
    }
    let key = f.keys();
    let file = root.join(".VAULT-TOKEN");
    let unknown = root.join("SYNTHETIC-CANARY");
    fs::write(&file, br#"{"password":"synthetic"}"#).unwrap();
    fs::write(&unknown, br#"{"token":"synthetic"}"#).unwrap();
    let path = root.to_str().unwrap();
    let db = catalog.to_str().unwrap();
    let key = key.to_str().unwrap();
    for (run, version, candidates) in [("older", "2", 0), ("current", "3", 1)] {
        let report = query(&[
            "scan",
            "--summary",
            "--profile-registry",
            version,
            "--save",
            db,
            key,
            "domain.synthetic",
            run,
            path,
        ]);
        assert_eq!(
            report["profile_registry_version"],
            version.parse::<u32>().unwrap()
        );
        assert_eq!(report["regular_file_visits"], 2);
        assert_eq!(report["unique_candidates"], candidates);
        let scan = query(&["catalog", db, key, "domain.synthetic", run]);
        let observations = scan["result"]["observations"].as_array().unwrap();
        assert_eq!(observations.len(), candidates);
        if let Some(first) = observations.first() {
            assert_eq!(first["rule_id"], "profile.v3.credential-config");
        }
    }
    let unlike = cli(&["reconcile", db, key, "domain.synthetic", "older", "current"]);
    assert!(!unlike.status.success() && unlike.stdout.is_empty());
    query(&["verify", db, key, "domain.synthetic"]);
    let sample = |version| {
        query(&[
            "synthetic-format-files",
            "2026-03-01T00:00:00Z",
            "--profile-registry",
            version,
            "--",
            file.to_str().unwrap(),
            unknown.to_str().unwrap(),
        ])
    };
    let old = sample("2");
    let new = sample("3");
    assert_eq!(
        old["filename"],
        serde_json::json!({"registry_version":2,"profiles":[null,null]})
    );
    assert_eq!(
        new["filename"],
        serde_json::json!({"registry_version":3,"profiles":["credential-config",null]})
    );
    for field in ["samples", "credential_value_kinds"] {
        assert_eq!(old[field], new[field]);
    }
    assert_eq!(
        new["samples"],
        serde_json::json!([["json_object", true], ["json_object", true]])
    );
    assert!(!new.to_string().contains("SYNTHETIC-CANARY"));
}

#[test]
fn contextual_registry_replays_both_versions_with_independent_content_evidence() {
    use ds_domain::snapshot::Snapshot;
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;

    let f = Fixture::new();
    let root = f.0.join("scope-CANARY");
    let catalog = f.0.join("db");
    for path in [&root, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let files = [
        root.join("etc/ssh/ssh_config.d/01-CANARY.CONF"),
        root.join("etc/not-ssh/ssh_config.d/02-CANARY.conf"),
        root.join("state/private-keys-v1.d/03-CANARY.key"),
        root.join("unprofiled-CANARY"),
    ];
    for path in &files {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let keys = f.keys();
    let [root, db, keys] = [&root, &catalog, &keys].map(|p| p.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let earlier = ["--profile-registry", "4"];
    let capture = |run, flags: &[&str]| {
        query(
            &[
                &["scan", "--summary"][..],
                flags,
                &["--save"],
                &scope,
                &[run, "--", root],
            ]
            .concat(),
        )
    };
    let legacy = capture("earlier", &earlier);
    let current = capture("later", &["--profile-registry", "5"]);
    for summary in [&legacy, &current] {
        assert_eq!(summary["unprofiled_candidates"], 1);
        assert_eq!(summary["unique_candidates"], 4);
        assert_eq!(summary["content_examined"], false);
    }
    assert_eq!(legacy["profile_registry_version"], 4);
    assert_eq!(current["profile_registry_version"], 5);

    let query_scan = |run| {
        let output = cli(&[&["snapshot"][..], &scope, &[run]].concat());
        assert!(output.status.success() && output.stderr.is_empty());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
        let snapshot = Snapshot::decode(&output.stdout).unwrap();
        let graph = snapshot.graph().unwrap();
        graph
            .graph()
            .observations
            .iter()
            .map(|item| item.rule_id.clone())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let old = query_scan("earlier");
    let new = query_scan("later");
    assert_eq!(
        old,
        [
            "profile.v4.key-material",
            "profile.v4.structured-config",
            "profile.v4.unprofiled-file"
        ]
        .map(String::from)
        .into()
    );
    assert_eq!(
        new,
        [
            "profile.v5.openpgp",
            "profile.v5.ssh-config",
            "profile.v5.structured-config",
            "profile.v5.unprofiled-file"
        ]
        .map(String::from)
        .into()
    );
    let unlike = cli(&[&["reconcile"][..], &scope, &["earlier", "later"]].concat());
    assert_eq!(unlike.status.code(), Some(1));
    assert!(unlike.stdout.is_empty());
    query(&[&["verify"][..], &scope].concat());

    let content = |version| {
        query(
            &[
                &[
                    "synthetic-format-files",
                    "2026-03-01T00:00:00Z",
                    "--profile-registry",
                    version,
                    "--",
                ][..],
                &files.each_ref().map(|path| path.to_str().unwrap()),
            ]
            .concat(),
        )
    };
    let earlier = content("4");
    let later = content("5");
    assert_eq!(
        earlier["filename"]["profiles"],
        json!([
            "structured-config",
            "structured-config",
            "key-material",
            null
        ])
    );
    assert_eq!(
        later["filename"]["profiles"],
        json!(["ssh-config", "structured-config", "openpgp", null])
    );
    assert_eq!(earlier["samples"], later["samples"]);
    assert_eq!(
        earlier["credential_value_kinds"],
        later["credential_value_kinds"]
    );
    assert_eq!(
        later["samples"],
        json!(vec![json!(["json_object", true]); 4])
    );
    assert!(!later.to_string().contains("CANARY"));
}

use ds_domain::{ScanReport, SkipReason};
use std::path::Path;
fn run(args: &[&str], paths: &[&Path]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("scan")
        .args(args)
        .args(paths)
        .output()
        .unwrap()
}
fn report(args: &[&str], paths: &[&Path]) -> ScanReport {
    let output = run(args, paths);
    let r: ScanReport = serde_json::from_slice(&output.stdout).unwrap();
    assert!(r.structurally_valid() && output.stderr.is_empty());
    assert_eq!(
        output.status.code(),
        Some(if r.complete_within_requested_scope {
            0
        } else {
            2
        })
    );
    r
}

#[test]
fn explicit_files_hardlinks_plans_and_overlapping_scopes() {
    let f = Fixture::new();
    let a = f.0.join("a.crt");
    let b = f.0.join("b.crt");
    fs::write(&a, b"synthetic").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let one = report(&[], &[&a, &a]);
    assert_eq!(one.visited, 1);
    assert_eq!(
        one.candidates[0].kind,
        ds_domain::CandidateKind::CertificateCandidate
    );
    let both = report(&[], &[&f.0, &a]);
    assert_eq!(both.candidates.len(), 2);
    assert_eq!(both.regular_file_visits, 3);
    assert!(both
        .candidates
        .iter()
        .all(|c| c.evidence == ds_domain::Evidence::FilenameOnly));
    let summary = run(&["--summary"], &[&f.0, &a]);
    assert!(summary.status.success());
    assert_eq!(
        ds_domain::coverage::Summary::decode(&summary.stdout),
        ds_domain::coverage::Summary::from_scan(&both)
    );
    let plan = run(&["--plan"], &[&a, &b]);
    assert!(plan.status.success());
    assert_eq!(plan.stdout, run(&["--plan"], &[&b, &a, &a]).stdout);
}

#[test]
fn partition_plan_round_trips_native_targets_into_the_catalog() {
    use std::{
        ffi::OsString,
        os::unix::{
            ffi::OsStringExt,
            fs::{symlink, DirBuilderExt},
        },
    };

    let f = Fixture::new();
    let root = f.0.join("source");
    let nested = root.join("nested");
    let db = f.0.join("catalog");
    fs::create_dir_all(&nested).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = f.keys();
    fs::write(nested.join("nested.crt"), b"content-CANARY").unwrap();
    for n in 0..128 {
        fs::File::create_new(root.join(format!("{n:03}.env"))).unwrap();
    }
    let native = root.join(OsString::from_vec(b"native-\xff".to_vec()));
    fs::File::create_new(&native).unwrap();
    let outside = f.0.join("outside.env");
    fs::File::create_new(&outside).unwrap();
    symlink(&outside, root.join("link.env")).unwrap();
    let output = cli(&["scan-partitions", "--", root.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    assert!(!output
        .stdout
        .windows(14)
        .any(|window| window == b"content-CANARY"));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["mode"], "scan_partitions");
    assert_eq!(plan["visited"], 131);
    assert_eq!(plan["skipped"], serde_json::json!({"symlink": 1}));
    assert_eq!(plan["complete_directory_listing"], false);
    let partitions = plan["partitions"].as_array().unwrap();
    let native_hex = ds_domain::path_hex(native.as_os_str().as_encoded_bytes());
    let [db, keys] = [&db, &keys].map(|path| path.to_str().unwrap());
    assert_eq!(partitions.len(), 3);
    for (position, partition) in partitions.iter().enumerate() {
        let run = format!("part-{position}");
        if position == 0 {
            assert_eq!(partition["recursive"], true);
        } else {
            assert_eq!(partition["recursive"], false);
            assert_eq!(partition["max_depth"], 0);
        }
        let paths = partition["targets_hex"].as_array().unwrap();
        assert_eq!(paths.len(), [1, 128, 1][position]);
        if position == 2 {
            assert_eq!(paths[0], native_hex);
        }
        let summary = query(&[
            "scan",
            "--summary",
            "--save",
            db,
            keys,
            "lab",
            &run,
            "--partition-json",
            &partition.to_string(),
        ]);
        assert_eq!(summary["unique_candidates"], [1, 128, 1][position]);
        assert_eq!(summary["unprofiled_candidates"], u64::from(position == 2));
        assert_eq!(query(&["coverage", db, keys, "lab", &run]), summary);
    }
    let nested_plan = query(&[
        "scan-partitions",
        "--partition-json",
        &partitions[0].to_string(),
    ]);
    assert_eq!(nested_plan["complete_directory_listing"], true);
    assert_eq!(nested_plan["visited"], 1);
    assert_eq!(nested_plan["partitions"][0]["recursive"], false);
    assert_eq!(
        cli(&[
            "scan-partitions",
            "--partition-json",
            &partitions[1].to_string()
        ])
        .status
        .code(),
        Some(1)
    );
    let limited = cli(&[
        "scan-partitions",
        "--max-entries",
        "1",
        "--",
        root.to_str().unwrap(),
    ]);
    assert_eq!(limited.status.code(), Some(2));
    let limited: serde_json::Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(limited["visited"], 1);
    assert_eq!(limited["stopped_by"], "entry_limit");
    fs::remove_file(&native).unwrap();
    fs::create_dir(&native).unwrap();
    fs::File::create_new(native.join("unexpected.env")).unwrap();
    let recipe = partitions[2].to_string();
    let changed = run(
        &[
            "--summary",
            "--max-depth",
            "64",
            "--partition-json",
            &recipe,
        ],
        &[],
    );
    assert_eq!(changed.status.code(), Some(2));
    let changed = ds_domain::coverage::Summary::decode(&changed.stdout).unwrap();
    assert_eq!(changed.unique_candidates, 0);
    assert_eq!(changed.skipped[&SkipReason::DepthLimit], 1);
    assert_eq!(
        run(&["--partition-json", &recipe], &[&outside])
            .status
            .code(),
        Some(1)
    );
    for invalid in ["xyz", "72656c", "2f00", "2f612f2e2e2f62"] {
        let invalid = serde_json::json!({"recursive": true, "targets_hex": [invalid]});
        assert_eq!(
            run(&["--partition-json", &invalid.to_string()], &[])
                .status
                .code(),
            Some(1)
        );
    }
}

#[test]
fn special_files_symlink_ancestors_and_nonrecursive_limits() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let f = Fixture::new();
    let sub = f.0.join("sub");
    fs::create_dir(&sub).unwrap();
    fs::write(sub.join(".env"), b"synthetic").unwrap();
    symlink(&sub, f.0.join("link")).unwrap();
    let fifo = std::ffi::CString::new(f.0.join("pipe.env").as_os_str().as_bytes()).unwrap();
    // SAFETY: a private synthetic directory and a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let r = report(&["--no-recursive"], &[&f.0, &f.0.join("link/.env")]);
    for reason in [
        SkipReason::NonrecursiveDirectory,
        SkipReason::SpecialFile,
        SkipReason::Symlink,
        SkipReason::InaccessibleOrChanged,
    ] {
        assert_eq!(r.skipped[&reason], 1);
    }
    assert!(r.candidates.is_empty());
    assert_eq!(
        report(&["--max-depth", "0"], &[&f.0]).skipped[&SkipReason::DepthLimit],
        1
    );
}

#[test]
fn empty_scope_denied_missing_and_invalid_budget() {
    let f = Fixture::new();
    let r = report(
        &[],
        &[
            Path::new("/"),
            Path::new("/proc"),
            Path::new(""),
            &f.0.join("missing"),
        ],
    );
    assert_eq!(r.skipped[&SkipReason::DeniedPath], 3);
    assert_eq!(r.skipped[&SkipReason::PathMissing], 1);
    assert!(r.candidates.is_empty());
    assert_eq!(run(&["--max-entries", "0"], &[&f.0]).status.code(), Some(1));
    assert_eq!(run(&[], &[]).status.code(), Some(1));
}

#[test]
fn permission_denial_is_partial_and_redacted() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let dir = f.0.join("inaccessible");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join(".env"), b"synthetic").unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let output = run(&[], &[&dir]);
    let summary = run(&["--summary"], &[&f.0, &f.0.join("missing-canary")]);
    let partitioned = cli(&["scan-partitions", "--summary", "--", f.0.to_str().unwrap()]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        output.status.code(),
        Some(2),
        "run tests as an unprivileged user"
    );
    let r: ScanReport = serde_json::from_slice(&output.stdout).unwrap();
    assert!(r.candidates.is_empty() && output.stderr.is_empty());
    assert_eq!(r.skipped[&SkipReason::AccessDenied], 1);
    for output in [&summary, &partitioned] {
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stderr.is_empty());
        let text = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!text.contains("inaccessible"));
        assert!(!text.contains("missing-canary"));
    }
    let summary = ds_domain::coverage::Summary::decode(&summary.stdout).unwrap();
    assert_eq!(summary.skipped[&SkipReason::AccessDenied], 1);
    assert_eq!(summary.skipped[&SkipReason::PathMissing], 1);
    let partitioned =
        ds_domain::coverage::partition_summary::TreeSummary::decode(&partitioned.stdout).unwrap();
    assert_eq!(partitioned.totals.skipped[&SkipReason::AccessDenied], 1);
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(args)
        .output()
        .unwrap()
}
fn query(args: &[&str]) -> serde_json::Value {
    let out = cli(args);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn closed_result_pipe_reports_a_delivery_error_and_keeps_committed_observations() {
    use std::{
        os::{
            fd::{FromRawFd, OwnedFd},
            unix::fs::DirBuilderExt,
        },
        process::Stdio,
    };

    fn closed_pipe() -> Stdio {
        let mut fds = [-1; 2];
        // SAFETY: pipe2 initializes two valid descriptors on success.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: the two descriptors above are fresh and independently owned.
        let [reader, writer] = fds.map(|fd| unsafe { OwnedFd::from_raw_fd(fd) });
        drop(reader);
        Stdio::from(writer)
    }

    let assert_output_failed = |args: &[&str]| {
        let result = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdout(closed_pipe())
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{args:?} {result:?}");
        assert_eq!(
            result.stderr, b"{\"error\":\"output_failed\"}\n",
            "{args:?}"
        );
    };

    let fixture = Fixture::new();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("input");
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    fs::write(source.join("sample.env"), b"TOKEN=synthetic-CANARY\n").unwrap();
    let keys_path = fixture.keys();
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|path| path.to_str().unwrap());
    for args in [
        &["--help"][..],
        &["profiles"],
        &["scan", "--summary", "--", root],
        &["scan", "--snapshot", "--", root],
        &["scan-partitions", "--summary", "--", root],
        &["scan-partitions", "--page-size", "1", "--", root],
    ] {
        assert_output_failed(args);
    }

    let domain = "domain.synthetic";
    let capture = [
        "capture-formats",
        db,
        keys,
        domain,
        "capture",
        "formats",
        "--",
        root,
    ];
    assert_output_failed(&capture);
    let coverage = ["capture-format-coverage", db, keys, domain, "capture"];
    assert_output_failed(&coverage);
    assert_eq!(query(&coverage)["captures"][0]["coverage"]["observed"], 1);
    let resumed = query(&capture);
    assert_eq!(resumed["capture"]["reused"], true);
    assert_eq!(resumed["observation"]["items"], serde_json::json!([]));
    assert_eq!(query(&["verify", db, keys, domain])["verified"], true);

    let result = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .arg("invalid-test-command")
        .stderr(closed_pipe())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}

#[test]
fn offline_scan_reopen_query_review_and_domain_boundary() {
    use std::os::unix::fs::PermissionsExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.to_str().unwrap();
    let file = f.0.join("synthetic-canary.env");
    fs::write(&file, b"SYNTHETIC-CONTENT-CANARY").unwrap();
    let save = ["--save", path, keys, "domain.test", "first"];
    let result = run(&save, &[&file]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let db = dir.join("catalog.sqlite");
    assert_eq!(
        fs::metadata(&db).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let bytes = fs::read(&db).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    let rule = format!(
        "profile.v{}.dotenv",
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    for token in [
        rule.as_str(),
        "domain.test",
        "graph_snapshots",
        "synthetic-canary",
        "SYNTHETIC-CONTENT-CANARY",
        &ds_domain::path_hex(file.as_os_str().as_encoded_bytes()),
    ] {
        assert!(!bytes.windows(token.len()).any(|x| x == token.as_bytes()));
    }
    let catalog = query(&["catalog", path, keys, "domain.test", "first"]);
    assert_eq!(catalog["result"]["observations"][0]["rule_id"], rule);
    let plan = query(&[
        "plan",
        path,
        keys,
        "domain.test",
        "first",
        "occ.00000",
        "remove-file",
    ]);
    assert_eq!(plan["result"]["read_only"], true);
    assert_eq!(fs::read(&file).unwrap(), b"SYNTHETIC-CONTENT-CANARY");
    assert_eq!(fs::read(&db).unwrap(), bytes);
    let lineage = query(&["lineage", path, keys, "domain.test", "first", "occ.00000"]);
    assert_eq!(lineage["result"]["reached"][0]["id"], "source.scan");
    let impact = query(&["impact", path, keys, "domain.test", "first", "source.scan"]);
    assert_eq!(impact["result"]["reached"][0]["id"], "occ.00000");
    let review = query(&[
        "review",
        path,
        keys,
        "domain.test",
        "first",
        "2026-01-01T00:00:00Z",
    ]);
    assert_eq!(
        review["result"]["findings"][0]["rule"],
        "occurrence_without_version"
    );
    let wrong = cli(&["catalog", path, keys, "domain.other", "first"]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(wrong.stdout.is_empty());
    assert_eq!(run(&save, &[&f.0.join("missing")]).status.code(), Some(1));
    assert_eq!(
        query(&["catalog", path, keys, "domain.test", "first"]),
        catalog
    );
    let partial = run(
        &["--save", path, keys, "domain.test", "second"],
        &[&file, &f.0.join("missing")],
    );
    assert_eq!(partial.status.code(), Some(2));
    assert_eq!(
        query(&["catalog", path, keys, "domain.test", "second"])["result"]["page"]
            ["incomplete_source_coverage"],
        true
    );
}

#[test]
fn rejects_insecure_storage_and_never_falls_back() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::create_dir(&dir).unwrap();
    let file = f.0.join("sample.env");
    fs::write(&file, b"synthetic").unwrap();
    let db = dir.join("catalog.sqlite");
    let reject = |p: &Path| {
        let result = run(
            &["--save", p.to_str().unwrap(), keys, "domain.test", "first"],
            &[&file],
        );
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&result.stderr).trim(),
            r#"{"error":"catalog_unavailable"}"#
        );
    };
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    reject(&dir);
    assert!(!db.exists());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    let alias = f.0.join("alias");
    symlink(&dir, &alias).unwrap();
    reject(&alias);
    symlink(&file, &db).unwrap();
    reject(&dir);
    fs::remove_file(&db).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&file, &db).unwrap();
    reject(&dir);
    assert_eq!(fs::read(file).unwrap(), b"synthetic");
}

#[test]
fn demo_distinguishes_inferred_consumers_and_reuse() {
    let demo = query(&["demo", "impact", "asset.a"]);
    assert_eq!(demo["synthetic"], true);
    let reached = demo["result"]["reached"].as_array().unwrap();
    assert!(reached
        .iter()
        .any(|r| r["id"] == "workload.demo" && r["confirmed_path_found"] == false));
    assert!(reached.iter().all(|r| r["id"] != "v.b1"));
}

#[test]
fn rejects_ambiguous_recovery_state_and_corrupt_database() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let dir = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let path = dir.to_str().unwrap();
    let db = dir.join("catalog.sqlite");
    let refused = || {
        let r = cli(&["catalog", path, keys, "domain.test", "first"]);
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
    };
    refused();
    assert!(!db.exists());
    let file = f.0.join("a.env");
    fs::write(&file, b"synthetic").unwrap();
    assert!(
        run(&["--save", path, keys, "domain.test", "first"], &[&file])
            .status
            .success()
    );
    let journal = dir.join("catalog.sqlite-journal");
    fs::write(&journal, b"synthetic").unwrap();
    refused();
    fs::remove_file(journal).unwrap();
    fs::write(&db, b"synthetic corrupt").unwrap();
    refused();
    assert_eq!(fs::read(db).unwrap(), b"synthetic corrupt");
}

#[test]
fn symlink_profiles_count_only_omitted_visits() {
    use ds_domain::{
        coverage::{symlink_profiles::Report, Summary},
        snapshot::Profile,
    };
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let source = fixture.0.join("scope");
    fs::create_dir(&source).unwrap();
    let outside = fixture.0.join("synthetic-external-directory");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("outside-target.key"), "SYNTHETIC").unwrap();
    fs::write(source.join("regular.crt"), "SYNTHETIC").unwrap();
    for (name, target) in [
        ("synthetic-link.crt", outside.as_path()),
        ("synthetic-link.pem", Path::new("missing-synthetic-target")),
        (".env.synthetic-link", Path::new("regular.crt")),
        ("synthetic-loop", Path::new("synthetic-loop")),
    ] {
        symlink(target, source.join(name)).unwrap();
    }

    let output = run(&["--summary", "--symlink-profiles"], &[&source]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let receipt = Report::decode(&output.stdout).unwrap();
    assert_eq!(receipt.symlink_visits(), 4);
    assert_eq!(receipt.unmatched_visits, 1);
    assert_eq!(receipt.summary.regular_file_visits, 1);
    assert_eq!(
        receipt
            .profiles
            .iter()
            .map(|row| (row.profile, row.visits))
            .collect::<Vec<_>>(),
        [
            (Profile::Certificate, 1),
            (Profile::CryptoMaterial, 1),
            (Profile::Dotenv, 1)
        ]
    );
    let plain = run(&["--summary"], &[&source]);
    assert_eq!(plain.status.code(), Some(2));
    assert_eq!(receipt.summary, Summary::decode(&plain.stdout).unwrap());
    let serialized = String::from_utf8(output.stdout).unwrap();
    assert!(!serialized.contains("synthetic"));

    let wire: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    let mut invalid = wire.clone();
    invalid["profiles"][0]["name"] = serde_json::json!("synthetic-link.crt");
    assert!(Report::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    invalid = wire.clone();
    invalid["profiles"][0]["profile"] = serde_json::json!("unprofiled-file");
    assert!(Report::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    invalid = wire.clone();
    invalid["profiles"][1] = invalid["profiles"][0].clone();
    assert!(Report::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    invalid = wire;
    invalid["unmatched_visits"] = serde_json::json!(2);
    assert!(Report::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    let invalid = run(&["--symlink-profiles"], &[&source]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
}

#[test]
fn filename_profile_summary_counts_only_retained_candidate_paths() {
    use ds_domain::coverage::{symlink_profiles::Report, Summary};
    use serde_json::{json, Value};
    use std::os::unix::fs::symlink;

    let fixture = Fixture::new();
    let root = fixture.0.join("scope-CANARY");
    let inner = root.join("nested-CANARY");
    fs::create_dir_all(&inner).unwrap();
    let vault = inner.join("vault-CANARY.kdbx");
    fs::write(&vault, b"SYNTHETIC-CANARY").unwrap();
    fs::hard_link(&vault, root.join("copy-CANARY.kdbx")).unwrap();
    fs::write(root.join("unknown-CANARY"), b"").unwrap();
    fs::write(root.join("list-CANARY.crl"), b"").unwrap();
    symlink("list-CANARY.crl", root.join("link-CANARY.crl")).unwrap();

    let targets = &[root.as_path(), inner.as_path(), vault.as_path()];
    let scan = |args: &[&str]| {
        let output = run(args, targets);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stderr.is_empty());
        assert!(!std::str::from_utf8(&output.stdout)
            .unwrap()
            .contains("CANARY"));
        output.stdout
    };
    let plain = scan(&["--summary"]);
    let bytes = scan(&["--summary", "--filename-profiles"]);
    let detailed = Summary::decode(&bytes).unwrap();
    let mut json: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["schema_version"], 3);
    assert_eq!(detailed.unique_candidates, 4);
    assert_eq!(detailed.regular_file_visits, 6);
    assert_eq!(json["content_examined"], false);
    let expected = json!({"keepass":2,"unprofiled-file":1,"x509-revocation-list":1});
    assert_eq!(json["filename_profiles"], expected);
    let links = scan(&["--summary", "--symlink-profiles", "--filename-profiles"]);
    let combined = Report::decode(&links).unwrap();
    assert_eq!(combined.summary, detailed);
    assert_eq!(combined.symlink_visits(), 1);
    assert_eq!(combined.profiles[0].profile.label(), "x509-revocation-list");

    for (field, value) in [
        ("schema_version", json!(2)),
        (
            "filename_profiles",
            json!({"keepass":2,"unprofiled-file":1}),
        ),
        (
            "filename_profiles",
            json!({"keepass":2,"unprofiled-file":2}),
        ),
        (
            "filename_profiles",
            json!({"keepass":2,"unprofiled-file":1,"unknown":1}),
        ),
        (
            "filename_profiles",
            json!({"keepass":2,"unprofiled-file":1,"certificate":1,"dotenv":0}),
        ),
        ("filename_profiles", Value::Null),
        ("profile_registry_version", json!(7)),
    ] {
        let mut invalid = json.clone();
        invalid[field] = value;
        assert!(Summary::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    let duplicate = std::str::from_utf8(&bytes)
        .unwrap()
        .replace("\"keepass\":2", "\"keepass\":1,\"keepass\":2");
    assert!(Summary::decode(duplicate.as_bytes()).is_none());
    json.as_object_mut().unwrap().remove("filename_profiles");
    json["schema_version"] = json!(2);
    assert_eq!(json, serde_json::from_slice::<Value>(&plain).unwrap());

    let old = scan(&[
        "--summary",
        "--filename-profiles",
        "--profile-registry",
        "2",
    ]);
    let old = Summary::decode(&old).unwrap();
    assert_eq!(old.unprofiled_candidates, None);
    assert_eq!(old.unique_candidates, 3);
    assert_eq!(
        serde_json::to_value(old.filename_profiles).unwrap(),
        json!({"keepass":2,"crypto-material":1})
    );
    let refused = run(&["--filename-profiles"], targets);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}

#[test]
fn summary_omits_locations_and_content() {
    let f = Fixture::new();
    let file = f.0.join("canary-name.env");
    fs::write(&file, b"SYNTHETIC-CANARY").unwrap();
    let out = run(&["--summary"], &[&file]);
    assert!(out.status.success() && out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["unique_candidates"], 1);
    assert_eq!(v["content_examined"], false);
    for marker in [
        "canary-name",
        "SYNTHETIC-CANARY",
        "path_hex",
        &ds_domain::path_hex(b"canary-name.env"),
    ] {
        assert!(!text.contains(marker));
    }
}

#[test]
fn historical_lineage_uses_only_visible_assertions() {
    let early = query(&["demo", "lineage", "v.a2", "--as-of", "2025-01-01T00:00:00Z"]);
    assert_eq!(early["result"]["includes_unversioned_structure"], false);
    assert!(early["result"]["links"].as_array().unwrap().is_empty());
    let later = query(&["demo", "lineage", "v.a2", "--as-of", "2026-01-01T00:00:00Z"]);
    assert!(!later["result"]["links"].as_array().unwrap().is_empty());
    assert_eq!(
        cli(&["demo", "lineage", "v.a2", "--as-of", "invalid"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn key_directory_check_reports_a_redacted_scope_refusal() {
    use serde_json::{json, Value};

    let output = cli(&["init-key", "--check", "relative-canary-key-directory"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stderr).unwrap(),
        json!({"error":"key_init_check_failed","reason":"invalid_directory_path"})
    );
    assert_eq!(
        cli(&["init-key", "--check"]).stderr,
        b"{\"error\":\"invalid_key_request\"}\n"
    );
}

#[test]
fn key_directory_check_leaves_an_admitted_directory_untouched() {
    use serde_json::{json, Value};
    use std::os::unix::fs::DirBuilderExt;
    let fixture = Fixture::new();
    let keys = fixture.0.join("synthetic-key-scope");
    fs::DirBuilder::new().mode(0o700).create(&keys).unwrap();
    let check = || cli(&["init-key", "--check", keys.to_str().unwrap()]);

    let empty = check();
    assert!(
        empty.status.success() && empty.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&empty.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&empty.stdout).unwrap(),
        json!({"key_directory":"empty","confinement":"active"})
    );
    assert!(fs::read_dir(&keys).unwrap().next().is_none());

    let other = keys.join("synthetic-canary");
    fs::write(&other, b"synthetic fixture").unwrap();
    let nonempty = check();
    assert_eq!(nonempty.status.code(), Some(1));
    assert!(nonempty.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&nonempty.stderr).unwrap(),
        json!({"error":"key_init_check_failed","reason":"key_directory_not_empty"})
    );
    assert_eq!(fs::read(&other).unwrap(), b"synthetic fixture");
    assert_eq!(fs::read_dir(&keys).unwrap().count(), 1);
}

#[test]
fn catalog_doctor_distinguishes_directory_refusals_from_storage_failures() {
    use ds_isolation::CATALOG_FILE_NAME;
    use serde_json::{json, Value};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let dir = fixture.0.join("catalog-canary");
    let public = fixture.0.join("public-canary");
    for (path, mode) in [(&dir, 0o700), (&public, 0o755)] {
        fs::DirBuilder::new().mode(mode).create(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    let [db, keys, public] = [&dir, &keys, &public].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    let check = |db, keys| cli(&["doctor", "--catalog", db, keys, domain]);
    let refused = |output: std::process::Output, stage, reason| {
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stderr).unwrap(),
            json!({"error":"catalog_check_failed","stage":stage,"reason":reason})
        );
    };

    refused(
        check(public, keys),
        "catalog_directory",
        "invalid_directory_mode",
    );
    refused(
        check(db, "relative-key-canary"),
        "key_directory",
        "invalid_directory_path",
    );
    refused(check(db, keys), "catalog_open", "catalog_unavailable");
    assert!(fs::read_dir(&dir).unwrap().next().is_none());

    let file = fixture.0.join("synthetic-canary");
    fs::write(&file, b"synthetic fixture").unwrap();
    let summary = run(
        &["--summary", "--save", db, keys, domain, "sample"],
        &[&file],
    );
    assert!(summary.status.success(), "{summary:?}");
    let catalog_file = dir.join(CATALOG_FILE_NAME);
    let before = fs::read(&catalog_file).unwrap();
    let checked = check(db, keys);
    assert!(
        checked.status.success() && checked.stderr.is_empty(),
        "{checked:?}"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&checked.stdout).unwrap(),
        json!({"schema_version":1,"verified":true,"confinement":"active"})
    );
    let wrong = Fixture::new();
    let wrong_keys = wrong.keys();
    refused(
        check(db, wrong_keys.to_str().unwrap()),
        "catalog_open",
        "catalog_unavailable",
    );
    assert_eq!(fs::read(&catalog_file).unwrap(), before);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn encrypted_copy_restore_refuses_wrong_keys_corruption_and_overwrite() {
    use ds_isolation::{CATALOG_COPY_FILE_NAME, CATALOG_FILE_NAME};
    use std::{
        io,
        os::unix::{fs::DirBuilderExt, process::CommandExt},
    };
    let f = Fixture::new();
    let other = Fixture::new();
    let key = f.keys();
    let newkey = other.keys();
    let key = key.to_str().unwrap();
    let newkey = newkey.to_str().unwrap();
    let dirs = ["db", "backup", "restored", "staged", "contended", "limited"].map(|s| {
        let p = f.0.join(s);
        fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        p
    });
    let [db, backup, restored, staged, contended, limited] =
        dirs.each_ref().map(|p| p.to_str().unwrap());
    assert!(!cli(&["init-key", key]).status.success());
    let file = f.0.join("config.json");
    fs::write(&file, b"synthetic").unwrap();
    assert!(run(&["--save", db, key, "lab", "r1"], &[&file])
        .status
        .success());
    let path = dirs[0].join(CATALOG_FILE_NAME);
    let source_bytes = fs::read(&path).unwrap();
    let original = query(&["catalog", db, key, "lab", "r1"]);
    assert_eq!(query(&["verify", db, key, "lab"])["verified"], true);
    let assert_refused = |r: std::process::Output| {
        assert_eq!(r.status.code(), Some(1));
        assert!(r.stdout.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&r.stderr).trim(),
            r#"{"error":"query_failed"}"#
        );
    };
    let refused = |args: &[&str]| assert_refused(cli(args));
    refused(&["verify", db, newkey, "lab"]);

    const FILE_LIMIT: libc::rlim_t = 16 * 1024;
    assert!(source_bytes.len() as libc::rlim_t > FILE_LIMIT);
    let mut constrained = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
    constrained.args(["copy", db, key, "lab", limited, newkey]);
    // SAFETY: only async-signal-safe syscalls change limits in the child.
    unsafe {
        constrained.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: FILE_LIMIT,
                rlim_max: FILE_LIMIT,
            };
            if libc::signal(libc::SIGXFSZ, libc::SIG_IGN) == libc::SIG_ERR
                || libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    assert_refused(constrained.output().unwrap());
    assert!(!dirs[5].join(CATALOG_FILE_NAME).exists());
    let failed_stage = dirs[5].join(CATALOG_COPY_FILE_NAME);
    let failed_bytes = fs::read(&failed_stage).unwrap();
    refused(&["verify", limited, newkey, "lab"]);
    refused(&["copy", db, key, "lab", limited, newkey]);
    assert_eq!(fs::read(failed_stage).unwrap(), failed_bytes);

    assert_eq!(
        query(&["copy", db, key, "lab", backup, newkey])["verified"],
        true
    );
    assert!(!dirs[1].join(CATALOG_COPY_FILE_NAME).exists());
    refused(&["copy", db, key, "lab", backup, newkey]);
    refused(&["verify", backup, key, "lab"]);
    let candidate = dirs[3].join(CATALOG_COPY_FILE_NAME);
    fs::copy(dirs[1].join(CATALOG_FILE_NAME), &candidate).unwrap();
    let unpublished_bytes = fs::read(&candidate).unwrap();
    refused(&["verify", staged, newkey, "lab"]);
    refused(&["copy", db, key, "lab", staged, newkey]);
    assert!(!dirs[3].join(CATALOG_FILE_NAME).exists());
    assert_eq!(fs::read(candidate).unwrap(), unpublished_bytes);

    let copy = || cli(&["copy", db, key, "lab", contended, newkey]);
    let outcomes = std::thread::scope(|scope| {
        let first = scope.spawn(copy);
        let second = scope.spawn(copy);
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_eq!(
        outcomes
            .iter()
            .filter(|result| result.status.success())
            .count(),
        1
    );
    assert_eq!(
        query(&["catalog", contended, newkey, "lab", "r1"]),
        original
    );
    assert!(!dirs[4].join(CATALOG_COPY_FILE_NAME).exists());
    assert_eq!(
        query(&["copy", backup, newkey, "lab", restored, key])["verified"],
        true
    );
    assert_eq!(query(&["catalog", restored, key, "lab", "r1"]), original);
    assert_eq!(fs::read(&path).unwrap(), source_bytes);
    let mut bytes = source_bytes;
    bytes[100] ^= 1;
    fs::write(path, bytes).unwrap();
    refused(&["verify", db, key, "lab"]);
    assert_eq!(query(&["catalog", backup, newkey, "lab", "r1"]), original);
}

#[test]
fn history_matches_scoped_locations_across_reordering_and_preserves_partial_coverage() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let k = f.keys();
    let keys = k.to_str().unwrap();
    let db = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let db = db.to_str().unwrap();
    let save =
        |name: &str, paths: &[&Path]| run(&["--summary", "--save", db, keys, "lab", name], paths);
    let b = root.join("b.env");
    fs::write(&b, b"synthetic").unwrap();
    fs::write(root.join("c.pem"), b"synthetic").unwrap();
    for target in [&f.0, &k, &k.join("catalog.key"), Path::new(db)] {
        let rejected = save("overlap", &[target]);
        assert_eq!(rejected.status.code(), Some(1));
        assert_eq!(rejected.stderr, b"{\"error\":\"unsafe_catalog_scope\"}\n");
        assert!(rejected.stdout.is_empty());
    }
    let first = save("a", &[&root]);
    assert!(first.status.success());
    assert_eq!(
        query(&["coverage", db, keys, "lab", "a"]),
        serde_json::from_slice::<serde_json::Value>(&first.stdout).unwrap()
    );
    fs::write(&b, b"longer synthetic").unwrap();
    fs::remove_file(root.join("c.pem")).unwrap();
    fs::write(root.join("a.env"), b"synthetic").unwrap();
    assert!(save("b", &[&root, &root]).status.success());
    let diff = query(&["diff", db, keys, "lab", "a", "b"]);
    assert_eq!(
        diff["comparison"],
        serde_json::json!({"both_complete":true,"shared_locations":1,"changed_size_or_profile":1,"only_in_first":1,"only_in_second":1,"absence_is_not_proof":true})
    );
    std::os::unix::fs::symlink(&root, root.join("loop")).unwrap();
    assert_eq!(save("partial", &[&root]).status.code(), Some(2));
    assert_eq!(
        query(&["diff", db, keys, "lab", "b", "partial"])["comparison"]["both_complete"],
        false
    );
    assert!(save("other", &[&b]).status.success());
    assert_eq!(
        cli(&["diff", db, keys, "lab", "a", "other"]).status.code(),
        Some(1)
    );
    let t = query(&["trace", db, keys, "lab", "a", "occ.00000"]);
    assert_eq!(t["observations"].as_array().unwrap().len(), 3);
    assert_eq!(t["observations"][1]["occurrence"], "occ.00001");
    assert_eq!(
        t["observations"][1]["changed_size_or_profile_from_anchor"],
        true
    );
    assert!(!t.to_string().contains("location_tag"));
    assert!(!t.to_string().contains("b.env"));
    let t = query(&["trace", db, keys, "lab", "a", "occ.00001", "1"]);
    assert_eq!(t["observations"][0]["occurrence"], serde_json::Value::Null);
    assert_eq!(t["observations"][1]["complete"], false);
    assert_eq!(t["absence_is_not_proof"], true);
    assert_eq!(
        cli(&["trace", db, keys, "lab", "a", "occ.01"])
            .status
            .code(),
        Some(1)
    );
    let page = query(&["history", db, keys, "lab", "2"]);
    assert_eq!(page["runs"][0]["run"], "partial");
    assert_eq!(page["runs"][0]["summary"]["skipped"]["symlink"], 1);
    assert_eq!(page["runs"].as_array().unwrap().len(), 2);
    assert!(!page.to_string().contains("location_tag"));
    assert!(!page.to_string().contains("b.env"));
    assert_eq!(query(&["verify", db, keys, "lab"])["verified"], true);
}

#[test]
fn rejects_inherited_named_fifo_before_scan() {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let f = Fixture::new();
    let pipe = f.0.join("named-pipe");
    let name = CString::new(pipe.as_os_str().as_bytes()).unwrap();
    // SAFETY: synthetic private fixture, NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let fd = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pipe)
        .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["scan", "--summary"])
        .arg(&f.0)
        .stdin(fd)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"offline_guard_unavailable\"}\n");
}

#[test]
fn doctor_never_enables_content_on_success_or_refusal() {
    let out = cli(&["doctor"]);
    if out.status.success() {
        let proof: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(proof["landlock_abi"].as_u64().unwrap() >= 3);
        assert_eq!(proof["directory_open_denied"], true);
        assert_eq!(proof["ipv4_socket_denied"], true);
        assert_eq!(proof["content_scanning_enabled"], false);
    } else {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(
            out.stderr,
            b"{\"error\":\"worker_isolation_unavailable\"}\n"
        );
    }
}

#[test]
fn cli_search_scopes_evidence_and_plans_stay_read_only() {
    let membership = query(&["demo", "identity", "occ.copy"]);
    assert_eq!(membership["result"]["asset"], "asset.a");
    assert_eq!(
        membership["result"]["same_version"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let out = query(&["demo", "find", "asset."]);
    assert!(out["result"]["page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .all(|i| i["id"].as_str().unwrap().starts_with("asset.")));
    let out = query(&["demo", "plan", "asset.a", "rotate"]);
    assert_eq!(out["schema_version"], 1);
    assert_eq!(out["result"]["read_only"], true);
    assert!(out["result"]["review"]
        .as_array()
        .unwrap()
        .contains(&serde_json::json!("check_unconfirmed_paths")));
    for args in [
        vec!["demo", "plan", "asset.a", "remove-file"],
        vec!["demo", "plan", "asset.a", "rotate", "--execute"],
        vec!["demo", "find", "../"],
        vec!["demo", "catalog", "asset.a", "ignored"],
    ] {
        assert_eq!(cli(&args).status.code(), Some(1));
    }
}

#[test]
fn logical_quota_counts_unknown_visits_and_progress_is_redacted() {
    let f = Fixture::new();
    let a = f.0.join("a-canary.unknown");
    let b = f.0.join("b-canary.env");
    fs::write(&a, b"1234").unwrap();
    fs::hard_link(&a, &b).unwrap();
    let targets = [a.as_path(), b.as_path()];
    let r = report(&["--max-bytes", "7"], &targets);
    assert_eq!(r.regular_file_visits, 2);
    assert_eq!(r.unmatched_regular_file_visits, 1);
    assert_eq!(r.skipped[&SkipReason::BudgetExhausted], 1);
    assert_eq!(r.candidates.len(), 1);
    assert_eq!(r.candidates[0].profile_id, "unprofiled-file");
    let out = run(&["--summary", "--max-bytes", "8", "--progress"], &targets);
    assert!(out.status.success());
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(summary.get("stopped_by").is_none());
    let text = std::str::from_utf8(&out.stderr).unwrap();
    assert!(!text.contains("canary") && !text.contains("1234"));
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events[0]["progress"]["visited"], 0);
    assert_eq!(
        events.last().unwrap()["progress"],
        serde_json::json!({"visited":2,"candidates":2,"logical_bytes":8,"finished":true})
    );
    for (flag, value, reason) in [
        ("--max-bytes", "7", "logical_byte_limit"),
        ("--max-entries", "1", "entry_limit"),
        ("--max-candidates", "1", "candidate_limit"),
    ] {
        let out = run(&["--summary", "--progress", flag, value], &targets);
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        let summary = ds_domain::coverage::Summary::decode(&out.stdout).unwrap();
        assert_eq!(summary.skipped[&SkipReason::BudgetExhausted], 1);
        assert_eq!(serde_json::to_value(summary).unwrap()["stopped_by"], reason);
        let diagnostic = std::str::from_utf8(&out.stderr).unwrap();
        assert!(!diagnostic.contains("canary") && !diagnostic.contains("1234"));
        let progress: serde_json::Value =
            serde_json::from_str(diagnostic.lines().last().unwrap()).unwrap();
        assert_eq!(progress["progress"]["finished"], true);
        assert_eq!(progress["progress"]["stopped_by"], reason);
    }
    assert_eq!(run(&["--max-bytes", "0"], &targets).status.code(), Some(1));
    assert_eq!(
        run(&["--plan", "--progress"], &targets).status.code(),
        Some(1)
    );
}

#[test]
fn sealed_synthetic_parsers_omit_values_and_refuse_invalid_input() {
    use std::{io::Write, process::Stdio};
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let redacted = |out: &std::process::Output| {
        for bytes in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(bytes).contains("SYNTHETIC-CANARY"));
        }
    };
    let format = ["synthetic-format"];
    let classified = pipe(&format, br#"{"password":"SYNTHETIC-CANARY"}"#);
    assert!(classified.status.success());
    redacted(&classified);
    let hint: serde_json::Value = serde_json::from_slice(&classified.stdout).unwrap();
    assert_eq!(hint["hint"]["format"], "json_object");
    assert_eq!(hint["hint"]["potential_credential_field"], true);
    let too_large = pipe(&format, &[b'a'; 8193]);
    assert_eq!(too_large.status.code(), Some(1));
    assert!(too_large.stdout.is_empty());
    let regular = Fixture::new();
    let path = regular.0.join("source.json");
    fs::write(&path, br#"{"password":"SYNTHETIC-CANARY"}"#).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(format)
        .stdin(fs::File::open(path).unwrap())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());

    let certificate = rcgen::generate_simple_self_signed(vec!["SYNTHETIC-CANARY.invalid".into()])
        .unwrap()
        .cert;
    let pki = ["synthetic-pki", "2026-01-01T00:00:00Z", "catalog"];
    let catalog = pipe(&pki, certificate.der());
    assert!(catalog.status.success(), "{:?}", catalog.stderr);
    redacted(&catalog);
    let listing: serde_json::Value = serde_json::from_slice(&catalog.stdout).unwrap();
    assert_eq!(listing["synthetic"], true);
    assert!(listing["result"]["page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == "certificate.0"));
    let invalid = pipe(&pki, b"-----BEGIN PRIVATE KEY-----\nSYNTHETIC-CANARY\n");
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    redacted(&invalid);
    let context = [
        "synthetic-pki-context",
        "2026-01-01T00:00:00Z",
        "impact",
        "certificate.0",
    ];
    let with_header = |header: &[u8]| [header, b"\n", certificate.der().as_ref()].concat();
    let result = pipe(
        &context,
        &with_header(br#"{"schema_version":1,"stores":[[1,0]],"deployments":[[2,0]]}"#),
    );
    assert!(result.status.success());
    redacted(&result);
    let report = String::from_utf8_lossy(&result.stdout);
    assert!(report.contains("deployment.2"));
    for header in [
        br#"{"schema_version":1,"stores":[[1,1]],"deployments":[]}"#.as_slice(),
        br#"{"schema_version":1,"stores":[],"deployments":[[1,0]],"password":"SYNTHETIC-CANARY"}"#,
    ] {
        let invalid = pipe(&context, &with_header(header));
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
        redacted(&invalid);
    }
}

#[test]
fn sealed_format_batch_projects_only_per_sample_evidence() {
    use std::{io::Write, process::Stdio};

    const AT: &str = "2026-01-03T00:00:00Z";
    let pipe = |command: &[&str], query: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(command)
            .args(query)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(data) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        let result = child.wait_with_output().unwrap();
        for bytes in [&result.stdout, &result.stderr] {
            let output = String::from_utf8_lossy(bytes);
            assert!(!output.contains("SYNTHETIC-CANARY") && !output.contains("SYNTHETIC_CANARY"));
        }
        result
    };
    let run = |at, query: &[&str], data: &[u8]| pipe(&["synthetic-formats", at], query, data);
    let framed = |samples: &[&[u8]]| {
        let mut data = serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "sizes": samples.iter().map(|sample| sample.len()).collect::<Vec<_>>(),
        }))
        .unwrap();
        data.push(b'\n');
        for sample in samples {
            data.extend_from_slice(sample);
        }
        data
    };
    let utf16: Vec<_> = [0xff, 0xfe]
        .into_iter()
        .chain(
            "token: ${SYNTHETIC_CANARY}\npassword: null\napi_key: SYNTHETIC-CANARY\nsecret: false"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    let over_document_budget = format!(
        r#"{{"token":"SYNTHETIC-CANARY","items":[{}0]}}"#,
        "0,".repeat(256)
    );
    let samples: [&[u8]; 11] = [
        br#"{"label":"SYNTHETIC-CANARY"}"#,
        &utf16,
        b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5",
        b"\xff",
        br#"{"token":"SYNTHETIC-CANARY",}"#,
        b"",
        b"\xc6\x16\x04\0\0\0\0\x01SYNTHETIC-CANARY",
        b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nSYNTHETIC-CANARY",
        b"host-SYNTHETIC-CANARY.invalid:5432:SYNTHETIC-CANARY-db:SYNTHETIC-CANARY-user:${SYNTHETIC_CANARY}",
        b"machine host-SYNTHETIC-CANARY.invalid login SYNTHETIC-CANARY password \"\"\nmacdef fixture\npassword ignore-SYNTHETIC-CANARY\n\n",
        over_document_budget.as_bytes(),
    ];
    let data = framed(&samples);
    let catalog = run(AT, &["catalog"], &data);
    assert!(catalog.status.success(), "{:?}", catalog.stderr);
    let snapshot = run(AT, &["snapshot"], &data);
    assert!(snapshot.status.success(), "{:?}", snapshot.stderr);
    let workspace = Fixture::new();
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let names = [
        OsStr::from_bytes(b"SYNTHETIC-CANARY-\xff"),
        OsStr::new("SYNTHETIC-CANARY.zip"),
        OsStr::new("--synthetic.kdbx.txt"),
        OsStr::new("opaque"),
        OsStr::new("malformed"),
        OsStr::new("empty"),
        OsStr::new("binary-without-extension"),
        OsStr::new("armored.json"),
        OsStr::new("database-access"),
        OsStr::new("transfer.toml"),
        OsStr::new("budget-without-extension"),
    ];
    for (name, sample) in names.into_iter().zip(samples) {
        fs::write(workspace.0.join(name), sample).unwrap();
    }
    let classify_files = |paths: &[&OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .current_dir(&workspace.0)
            .args(["synthetic-format-files", AT, "--"])
            .args(paths)
            .output()
            .unwrap()
    };
    let files = classify_files(&names);
    assert!(files.status.success() && files.stderr.is_empty());
    assert_eq!(files.stdout, snapshot.stdout);
    assert!(!String::from_utf8_lossy(&files.stdout).contains("SYNTHETIC-CANARY"));

    let misleading = OsStr::new("SYNTHETIC-CANARY.toml");
    let array = b"[[]\n,{\"token\":\"SYNTHETIC-CANARY\"}]";
    fs::write(workspace.0.join(misleading), array).unwrap();
    let from_file = classify_files(&[misleading]);
    assert!(from_file.status.success() && from_file.stderr.is_empty());
    assert_eq!(
        from_file.stdout,
        run(AT, &["snapshot"], &framed(&[array])).stdout
    );

    std::os::unix::fs::symlink(names[0], workspace.0.join("symlink")).unwrap();
    fs::write(workspace.0.join("over-limit"), [b'x'; 8193]).unwrap();
    for paths in [
        &[][..],
        &[names[0], names[0]],
        &[names[0], OsStr::new("missing")],
        &[names[0], OsStr::new("over-limit")],
        &[names[0], OsStr::new("symlink")],
    ] {
        let out = classify_files(paths);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
    let max_files: Vec<_> = (0..65).map(|i| format!("sample-{i}")).collect();
    for name in &max_files {
        fs::write(workspace.0.join(name), [b'a'; 8192]).unwrap();
    }
    let max_files: Vec<_> = max_files.iter().map(OsStr::new).collect();
    let max_batch = classify_files(&max_files[..64]);
    assert!(max_batch.status.success() && max_batch.stderr.is_empty());
    let output: serde_json::Value = serde_json::from_slice(&max_batch.stdout).unwrap();
    assert_eq!(output["samples"].as_array().unwrap().len(), 64);
    let excess = classify_files(&max_files);
    assert_eq!(excess.status.code(), Some(1));
    assert!(excess.stdout.is_empty());
    assert_eq!(excess.stderr, b"{\"error\":\"query_failed\"}\n");
    let restored = pipe(&["from-format-snapshot"], &["catalog"], &snapshot.stdout);
    assert!(restored.status.success(), "{:?}", restored.stderr);
    assert_eq!(catalog.stdout, restored.stdout);
    let wire: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    assert_eq!(wire["observed_at"], AT);
    assert_eq!(
        wire["credential_value_kinds"],
        serde_json::json!([0, 15, 0, 0, 0, 0, 0, 0, 4, 1, 0])
    );
    assert_eq!(wire["samples"][1], serde_json::json!(["yaml", true]));
    assert_eq!(
        wire["samples"][6],
        serde_json::json!(["open_pgp_public_key_header", false])
    );
    assert_eq!(
        wire["samples"][7],
        serde_json::json!(["open_pgp_secret_key_armor", false])
    );
    assert_eq!(wire["samples"][8], serde_json::json!(["pgpass", true]));
    assert_eq!(wire["samples"][9], serde_json::json!(["netrc", true]));
    assert_eq!(
        wire["samples"][10],
        serde_json::json!(["document_limit", false])
    );
    let budget = pipe(
        &["from-format-snapshot"],
        &["find-evidence", "document-limit"],
        &snapshot.stdout,
    );
    assert!(budget.status.success());
    let budget: serde_json::Value = serde_json::from_slice(&budget.stdout).unwrap();
    let hits = budget["result"]["page"]["items"].as_array().unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0]["id"], "sample.10");
    let assess = ["credential-coverage", "potential-credential-field"];
    let coverage = pipe(&["from-format-snapshot"], &assess, &snapshot.stdout);
    assert!(coverage.status.success() && coverage.stderr.is_empty());
    assert_eq!(coverage.stdout, run(AT, &assess, &data).stdout);
    let coverage: serde_json::Value = serde_json::from_slice(&coverage.stdout).unwrap();
    let result = &coverage["result"];
    assert_eq!(
        result["counts"],
        serde_json::json!({"observed":3,"no_match":1,"unassessed":7})
    );
    assert_eq!(result["incomplete_source_coverage"], true);
    assert_eq!(result["absence_is_not_proof"], true);
    assert_eq!(
        result["samples"][0],
        serde_json::json!({"id":"sample.00","status":"no_match"})
    );
    assert_eq!(
        result["samples"][10],
        serde_json::json!({"id":"sample.10","status":"unassessed","reason":"document_limit"})
    );
    for query in [
        &["credential-coverage", "document-limit"][..],
        &["credential-coverage", "potential-credential-field", "extra"],
    ] {
        let out = pipe(&["from-format-snapshot"], query, &snapshot.stdout);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    let mut invalid_hint = wire.clone();
    invalid_hint["samples"][1] = serde_json::json!(["opaque", true]);
    let mut unknown_rule = wire.clone();
    unknown_rule["rule_version"] = 999.into();
    let mut invalid_kind = wire.clone();
    invalid_kind["credential_value_kinds"][1] = 16.into();
    let mut mismatched_hint = wire.clone();
    mismatched_hint["credential_value_kinds"][1] = 0.into();
    let mut stray_kind = wire.clone();
    stray_kind["credential_value_kinds"][6] = 1.into();
    let mut pgpass_reference = wire.clone();
    pgpass_reference["credential_value_kinds"][8] = 2.into();
    let mut netrc_reference = wire.clone();
    netrc_reference["credential_value_kinds"][9] = 2.into();
    let mut no_pgpass_field = wire.clone();
    no_pgpass_field["samples"][8][1] = false.into();
    no_pgpass_field["credential_value_kinds"][8] = 0.into();
    let mut missing_kinds = wire.clone();
    missing_kinds
        .as_object_mut()
        .unwrap()
        .remove("credential_value_kinds");
    let mut null_kinds = wire.clone();
    null_kinds["credential_value_kinds"] = serde_json::Value::Null;
    let mut legacy = wire.clone();
    legacy["rule_version"] = 7.into();
    let password_file_on_legacy = legacy.clone();
    legacy["samples"].as_array_mut().unwrap().truncate(8);
    legacy["credential_value_kinds"]
        .as_array_mut()
        .unwrap()
        .truncate(8);
    let read_v7 = pipe(
        &["from-format-snapshot"],
        &["catalog"],
        &serde_json::to_vec(&legacy).unwrap(),
    );
    assert!(read_v7.status.success());
    let read_v7 = String::from_utf8(read_v7.stdout).unwrap();
    assert!(read_v7.contains("format.v7.credential-value-reference"));
    assert!(!read_v7.contains("format.v8."));
    legacy["rule_version"] = 6.into();
    let kinds_on_legacy = legacy.clone();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("credential_value_kinds");
    let previous = pipe(
        &["from-format-snapshot"],
        &["catalog"],
        &serde_json::to_vec(&legacy).unwrap(),
    );
    assert!(previous.status.success());
    let previous = String::from_utf8(previous.stdout).unwrap();
    assert!(previous.contains("format.v6.openpgp-public-key-header"));
    assert!(!previous.contains("credential-value-"));
    legacy["rule_version"] = 5.into();
    let old_openpgp = legacy.clone();
    legacy["samples"].as_array_mut().unwrap().truncate(6);
    let old_report = pipe(
        &["from-format-snapshot"],
        &["catalog"],
        &serde_json::to_vec(&legacy).unwrap(),
    );
    assert!(old_report.status.success());
    let old_report = String::from_utf8(old_report.stdout).unwrap();
    assert!(old_report.contains("format.v5.yaml"));
    assert!(!old_report.contains("format.v7."));
    let mut with_data = wire;
    with_data["sample_bytes"] = "SYNTHETIC-CANARY".into();
    for invalid in [
        invalid_hint,
        unknown_rule,
        old_openpgp,
        kinds_on_legacy,
        invalid_kind,
        mismatched_hint,
        stray_kind,
        missing_kinds,
        null_kinds,
        password_file_on_legacy,
        pgpass_reference,
        netrc_reference,
        no_pgpass_field,
        with_data,
    ] {
        let out = pipe(
            &["from-format-snapshot"],
            &["catalog"],
            &serde_json::to_vec(&invalid).unwrap(),
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    let catalog: serde_json::Value = serde_json::from_slice(&catalog.stdout).unwrap();
    assert_eq!(catalog["synthetic"], true);
    let result = &catalog["result"];
    assert_eq!(result["runs"][0]["coverage"], "partial");
    assert_eq!(result["page"]["items"].as_array().unwrap().len(), 12);
    assert_eq!(result["observations"].as_array().unwrap().len(), 20);
    let prefix = format!("format.v{}.", ds_domain::formats::RULE_VERSION);
    let rules_for = |id| {
        result["observations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["subject_id"] == id)
            .map(|o| {
                o["rule_id"]
                    .as_str()
                    .unwrap()
                    .strip_prefix(&prefix)
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(rules_for("sample.00"), ["json-object"]);
    assert_eq!(
        rules_for("sample.01"),
        [
            "credential-value-empty",
            "credential-value-literal",
            "credential-value-reference",
            "credential-value-unclassified",
            "potential-credential-field",
            "yaml"
        ]
    );
    assert_eq!(rules_for("sample.02"), ["kdbx-header"]);
    assert_eq!(rules_for("sample.03"), ["opaque"]);
    assert_eq!(rules_for("sample.04"), ["malformed"]);
    assert_eq!(rules_for("sample.05"), ["other-text"]);
    assert_eq!(rules_for("sample.06"), ["openpgp-public-key-header"]);
    assert_eq!(rules_for("sample.07"), ["openpgp-secret-key-armor"]);
    assert_eq!(
        rules_for("sample.08"),
        [
            "credential-value-literal",
            "potential-credential-field",
            "pgpass"
        ]
    );
    assert_eq!(
        rules_for("sample.09"),
        [
            "credential-value-empty",
            "potential-credential-field",
            "netrc"
        ]
    );
    assert_eq!(rules_for("sample.10"), ["document-limit"]);

    let overview = run(AT, &["overview"], &data);
    assert!(overview.status.success());
    let overview: serde_json::Value = serde_json::from_slice(&overview.stdout).unwrap();
    let counts = &overview["result"]["synthetic_format_observations"];
    assert_eq!(counts["field_hint_observations"], 3);
    assert_eq!(
        counts["by_credential_value_kind"],
        serde_json::json!({"empty":2,"reference":1,"literal":2,"unclassified":1})
    );
    assert_eq!(counts["by_format"]["opaque"], 1);
    assert_eq!(counts["by_format"]["malformed"], 1);
    assert_eq!(counts["by_format"]["document-limit"], 1);
    assert_eq!(counts["by_format"]["openpgp-public-key-header"], 1);
    assert_eq!(counts["by_format"]["openpgp-secret-key-armor"], 1);
    assert_eq!(counts["by_format"]["pgpass"], 1);
    assert_eq!(counts["by_format"]["netrc"], 1);

    let lineage = run(AT, &["lineage", "sample.01"], &data);
    assert!(lineage.status.success());
    let lineage: serde_json::Value = serde_json::from_slice(&lineage.stdout).unwrap();
    let links = lineage["result"]["links"].as_array().unwrap();
    assert!(links.iter().all(|edge| edge["kind"] == "structure"));
    assert!(links.iter().any(|edge| {
        edge["relation"] == "source_occurrence"
            && edge["from_id"] == "source.formats"
            && edge["to_id"] == "sample.01"
    }));
    assert_eq!(lineage["result"]["incomplete_source_coverage"], true);

    let largest_sample = vec![b'a'; 8192];
    assert!(
        run(AT, &["overview"], &framed(&[largest_sample.as_slice(); 64]))
            .status
            .success()
    );
    let dense = run(AT, &["snapshot"], &framed(&[samples[1]; 64]));
    assert!(dense.status.success() && dense.stdout.len() <= ds_domain::formats::MAX_SNAPSHOT_BYTES);
    let parsed = ds_domain::formats::FormatSnapshot::decode(&dense.stdout).unwrap();
    assert_eq!(parsed.graph().unwrap().graph().observations.len(), 64 * 6);
    let too_large = framed(&[&[b'a'; 8193]]);
    let too_many = framed(&[b"".as_slice(); 65]);
    let mut excess_header = vec![b' '; 1024];
    excess_header.extend_from_slice(&data);
    for invalid in [
        &data[..data.len() - 1],
        b"{\"schema_version\":1,\"sizes\":[0]}\nextra",
        b"{\"schema_version\":2,\"sizes\":[0]}\n",
        b"{\"schema_version\":1,\"sizes\":[]}\n",
        b"{\"schema_version\":1,\"sizes\":[0],\"path\":\"SYNTHETIC-CANARY\"}\n",
        b"{\"schema_version\":1,\"sizes\":[0],\"sizes\":[0]}\n",
        b"[1,[0]]\n",
        &too_large,
        &too_many,
        &excess_header,
    ] {
        let refused = run(AT, &["catalog"], invalid);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        assert_eq!(refused.stderr, b"{\"error\":\"query_failed\"}\n");
    }
    assert_eq!(
        run("SYNTHETIC-CANARY", &["catalog"], &data).status.code(),
        Some(1)
    );

    let source = workspace.0.join("batch");
    fs::write(&source, &data).unwrap();
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["synthetic-formats", AT, "catalog"])
        .stdin(fs::File::open(source).unwrap())
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
}

#[test]
fn sealed_format_profiles_follow_the_same_pinned_selections() {
    use ds_domain::{
        formats::{CredentialValueKind, Format, FormatEvidence, FormatSnapshot},
        graph::Method,
    };
    use std::{
        ffi::OsStr,
        io::Write,
        os::unix::{ffi::OsStrExt, fs::DirBuilderExt},
        process::Stdio,
    };
    const AT: &str = "2026-03-01T00:00:00Z";
    let f = Fixture::new();
    let tree = f.0.join("SYNTHETIC-ROOT-CANARY");
    let context = tree.join(".aws");
    fs::create_dir_all(&context).unwrap();
    fs::write(
        context.join("config"),
        b"[main]\npassword=SYNTHETIC-CONTENT-CANARY\n",
    )
    .unwrap();
    let misleading = tree.join("SYNTHETIC-MISLEADING.kdbx");
    fs::write(&misleading, br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#).unwrap();
    let unknown = tree.join(OsStr::from_bytes(b"extensionless-SYNTHETIC-\xff"));
    fs::write(
        &unknown,
        br#"{"stringData":{"SYNTHETIC-FIELD-CANARY":"SYNTHETIC-CONTENT-CANARY"},"kind":"Secret","apiVersion":"v1"}"#,
    )
    .unwrap();
    let public = include_str!("../../../fixtures/ssh-public-v1.txt");
    fs::write(tree.join("public-SYNTHETIC-KEY"), public).unwrap();
    let key = public.lines().nth(1).unwrap();
    fs::write(
        tree.join("restricted-SYNTHETIC-KEY"),
        format!("restrict,command=\"SYNTHETIC-COMMAND-CANARY\" {key}\n"),
    )
    .unwrap();
    fs::write(tree.join("too-big.env"), vec![b'x'; 8193]).unwrap();

    let inspect = |mode: &str, paths: &[&Path]| {
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args([mode, AT, "--with-profiles", "--"])
            .args(paths)
            .output()
            .unwrap()
    };
    let decoded = |out: &std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(
            !text.contains("SYNTHETIC-")
                && !text.contains(".aws/")
                && !text.contains("too-big")
                && !text.contains("AAAAC3Nza")
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let direct = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .arg("synthetic-format-file")
        .arg(&unknown)
        .output()
        .unwrap();
    assert_eq!(
        decoded(&direct),
        serde_json::json!({
            "rule_version":ds_domain::formats::RULE_VERSION,
            "hint":{"format":"json_object","potential_credential_field":true,"credential_value_kinds":["literal"]}
        })
    );
    let captured = inspect("synthetic-format-tree", &[&tree]);
    let value = decoded(&captured);
    assert_eq!(value["schema_version"], 3);
    assert_eq!(
        value["filename"]["registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(
        value["filename"]["profiles"],
        serde_json::json!(["provider-config", "keepass", null, null, null])
    );
    assert_eq!(
        value["samples"],
        serde_json::json!([
            ["ini", true],
            ["json_object", true],
            ["json_object", true],
            ["ssh_public_keys", false],
            ["ssh_authorized_keys", false]
        ])
    );
    assert_eq!(
        value["tree_coverage"],
        serde_json::json!({
            "entries_visited":7,"files_classified":5,"skipped_oversized":1,"skipped_sample_limit":0
        })
    );
    let explicit = inspect("synthetic-format-files", &[&unknown, &misleading]);
    let explicit = decoded(&explicit);
    assert_eq!(
        explicit["filename"]["profiles"],
        serde_json::json!([null, "keepass"])
    );
    assert!(explicit.get("tree_coverage").is_none());
    let ordinary = cli(&["synthetic-format-tree", AT, "--", tree.to_str().unwrap()]);
    assert_eq!(decoded(&ordinary)["schema_version"], 2);

    let snapshot = FormatSnapshot::decode(&captured.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    let filename_rule = format!(
        "profile.v{}.keepass",
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|o| o.subject_id == "sample.01"
            && o.method == Method::Filename
            && o.rule_id == filename_rule));
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|o| o.subject_id == "sample.01"
            && o.method == Method::SyntheticTest
            && o.rule_id == FormatEvidence::Detected(Format::JsonObject).rule_id()));
    assert!(!graph
        .graph()
        .observations
        .iter()
        .any(|o| o.subject_id == "sample.02" && o.method == Method::Filename));
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|o| o.subject_id == "sample.02"
            && o.rule_id
                == FormatEvidence::CredentialValue(CredentialValueKind::Literal).rule_id()));

    let run_pipe = |args: &[&str], bytes: &[u8]| {
        let mut process = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        process.stdin.take().unwrap().write_all(bytes).unwrap();
        process.wait_with_output().unwrap()
    };
    let overview = decoded(&run_pipe(
        &["from-format-snapshot", "overview"],
        &captured.stdout,
    ));
    assert_eq!(
        overview["result"]["filename_profiles"],
        serde_json::json!({"keepass":1,"provider-config":1})
    );
    assert_eq!(
        overview["result"]["synthetic_format_observations"]["by_format"]["json-object"],
        2
    );
    assert_eq!(overview["result"]["incomplete_source_coverage"], true);
    let formats = &overview["result"]["synthetic_format_observations"]["by_format"];
    assert_eq!(formats["ssh-public-keys"], 1);
    assert_eq!(formats["ssh-authorized-keys"], 1);

    let database = f.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&database).unwrap();
    let keys = f.keys();
    let (database, keys) = (database.to_str().unwrap(), keys.to_str().unwrap());
    let stored = run_pipe(
        &["put-format", database, keys, "domain.synthetic", "survey"],
        &captured.stdout,
    );
    assert_eq!(decoded(&stored), serde_json::json!({"stored":true}));
    let reopened = cli(&["get-format", database, keys, "domain.synthetic", "survey"]);
    assert_eq!(decoded(&reopened), value);
    assert_eq!(
        decoded(&run_pipe(
            &["from-format-snapshot", "overview"],
            &reopened.stdout
        )),
        overview
    );
    let page = decoded(&cli(&["list-formats", database, keys, "domain.synthetic"]));
    assert_eq!(
        page["runs"][0]["filename"],
        serde_json::json!({
            "registry_version":ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION,
            "profiled":2,"field_hints_without_profile":1
        })
    );
}

#[test]
fn sealed_format_tree_reports_coverage_and_refuses_unsafe_entries() {
    use std::{
        ffi::OsStr,
        io::Write,
        os::unix::{
            ffi::OsStrExt,
            fs::{symlink, PermissionsExt},
        },
        process::Stdio,
    };

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let tree = fixture.0.join("tree-path-canary");
    let nested = tree.join("sub");
    fs::create_dir_all(&nested).unwrap();
    let unnamed = nested.join(OsStr::from_bytes(b"extensionless-\xff"));
    fs::write(&unnamed, br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#).unwrap();
    fs::write(tree.join("a.jpg"), b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5").unwrap();
    fs::write(tree.join("z"), []).unwrap();
    let outside = fixture.0.join("outside");
    fs::write(&outside, b"OUTSIDE-CANARY").unwrap();

    let classify = |path: &Path| {
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .current_dir(&fixture.0)
            .args(["synthetic-format-tree", AT, "--"])
            .arg(path)
            .output()
            .unwrap()
    };
    let decode = |out: std::process::Output| {
        assert!(out.status.success(), "{:?}", out.stderr);
        assert!(out.stderr.is_empty());
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for canary in [
            "tree-path-canary",
            "extensionless",
            "SYNTHETIC-CONTENT-CANARY",
            "OUTSIDE-CANARY",
        ] {
            assert!(!text.contains(canary));
        }
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let result = decode(classify(Path::new("tree-path-canary")));
    assert_eq!(result, decode(classify(&tree)));
    assert_eq!(result["schema_version"], 2);
    assert_eq!(result["observed_at"], AT);
    assert_eq!(
        result["tree_coverage"],
        serde_json::json!({"entries_visited":4,"files_classified":3,"skipped_oversized":0,"skipped_sample_limit":0})
    );
    assert_eq!(
        result["samples"],
        serde_json::json!([
            ["kdbx_header", false],
            ["json_object", true],
            ["other_text", false]
        ])
    );

    let refuse = |path: &Path| {
        let out = classify(path);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    };
    refuse(&outside);
    refuse(Path::new("tree-path-canary/../tree-path-canary"));
    let alias = fixture.0.join("linked-tree");
    symlink(&tree, &alias).unwrap();
    refuse(&alias);
    let invalid = nested.join("invalid");
    symlink(&outside, &invalid).unwrap();
    refuse(&tree);
    fs::remove_file(&invalid).unwrap();
    fs::hard_link(&outside, &invalid).unwrap();
    refuse(&tree);
    fs::remove_file(&invalid).unwrap();
    let mut oversized = b"token=SYNTHETIC-CONTENT-CANARY".to_vec();
    oversized.resize(8193, b' ');
    fs::write(&invalid, &oversized).unwrap();
    fs::set_permissions(&invalid, fs::Permissions::from_mode(0o000)).unwrap();
    let limited = decode(classify(&tree));
    assert_eq!(limited["samples"], result["samples"]);
    assert_eq!(limited["tree_coverage"]["entries_visited"], 5);
    assert_eq!(limited["tree_coverage"]["skipped_oversized"], 1);

    let overview = |input: &serde_json::Value| {
        let mut reader = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(["from-format-snapshot", "overview"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        reader
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(input).unwrap())
            .unwrap();
        reader.wait_with_output().unwrap()
    };
    let displayed = decode(overview(&limited));
    assert_eq!(
        displayed["result"]["tree_coverage"],
        limited["tree_coverage"]
    );
    assert_eq!(displayed["result"]["incomplete_source_coverage"], true);
    let mut wrong_classified = limited.clone();
    wrong_classified["tree_coverage"]["files_classified"] = 0.into();
    let mut wrong_entries = limited.clone();
    wrong_entries["tree_coverage"]["entries_visited"] = 257.into();
    let mut wrong_skipped = limited.clone();
    wrong_skipped["tree_coverage"]["skipped_oversized"] = 3.into();
    let mut false_budget = limited.clone();
    false_budget["tree_coverage"]["skipped_sample_limit"] = 1.into();
    let mut private_field = limited.clone();
    private_field["tree_coverage"]["file_name"] = "SYNTHETIC-CONTENT-CANARY".into();
    let mut null_coverage = limited.clone();
    null_coverage["tree_coverage"] = serde_json::Value::Null;
    let mut missing_coverage = limited.clone();
    missing_coverage
        .as_object_mut()
        .unwrap()
        .remove("tree_coverage");
    let mut wrong_version = limited;
    wrong_version["schema_version"] = 1.into();
    for invalid in [
        wrong_classified,
        wrong_entries,
        wrong_skipped,
        false_budget,
        private_field,
        null_coverage,
        missing_coverage,
        wrong_version,
    ] {
        let out = overview(&invalid);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }

    let file_limit = fixture.0.join("file-limit");
    fs::create_dir(&file_limit).unwrap();
    let empty = decode(classify(&file_limit));
    assert_eq!(empty["samples"], serde_json::json!([]));
    assert_eq!(empty["tree_coverage"]["entries_visited"], 0);
    let displayed = decode(overview(&empty));
    assert_eq!(displayed["result"]["tree_coverage"]["files_classified"], 0);
    assert_eq!(displayed["result"]["inventory"]["occurrences"], 0);
    fs::write(file_limit.join("oversized"), oversized).unwrap();
    let files_unread = decode(classify(&file_limit));
    assert_eq!(files_unread["samples"], serde_json::json!([]));
    assert_eq!(files_unread["tree_coverage"]["skipped_oversized"], 1);
    for i in 0..64 {
        fs::write(file_limit.join(format!("{i:02}")), []).unwrap();
    }
    let at_limit = decode(classify(&file_limit));
    assert_eq!(at_limit["samples"].as_array().unwrap().len(), 64);
    assert_eq!(at_limit["tree_coverage"]["skipped_sample_limit"], 0);
    let extra = file_limit.join("extra");
    fs::write(&extra, b"token=SYNTHETIC-CONTENT-CANARY").unwrap();
    fs::set_permissions(&extra, fs::Permissions::from_mode(0o000)).unwrap();
    let after_limit = decode(classify(&file_limit));
    assert_eq!(after_limit["samples"], at_limit["samples"]);
    assert_eq!(after_limit["tree_coverage"]["skipped_sample_limit"], 1);
    assert_eq!(after_limit["tree_coverage"]["skipped_oversized"], 1);
    symlink(&outside, file_limit.join("zz-link")).unwrap();
    refuse(&file_limit);

    let entry_limit = fixture.0.join("entry-limit");
    fs::create_dir(&entry_limit).unwrap();
    fs::write(entry_limit.join("leaf"), [b'x'; 8192]).unwrap();
    for i in 0..255 {
        fs::create_dir(entry_limit.join(format!("dir-{i}"))).unwrap();
    }
    assert_eq!(
        decode(classify(&entry_limit))["samples"],
        serde_json::json!([["other_text", false]])
    );
    fs::create_dir(entry_limit.join("extra")).unwrap();
    refuse(&entry_limit);

    let depth_limit = fixture.0.join("depth-limit");
    let deep = (0..16).fold(depth_limit.clone(), |path, _| path.join("dir"));
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("leaf"), []).unwrap();
    assert_eq!(
        decode(classify(&depth_limit))["samples"],
        serde_json::json!([["other_text", false]])
    );
    fs::create_dir(deep.join("extra")).unwrap();
    refuse(&depth_limit);
}

#[test]
fn sealed_format_lineage_binds_workloads_to_the_saved_capture() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let tree = fixture.0.join("source");
    let database = fixture.0.join("db");
    let keys = fixture.0.join("keys");
    let copied = fixture.0.join("copy");
    for path in [&tree, &database, &keys, &copied] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = tree.join("extensionless");
    fs::write(&config, br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#).unwrap();
    let at = "2026-03-01T00:00:00Z";
    let domain = "domain.synthetic";
    let keys = keys.to_str().unwrap();
    let database = database.to_str().unwrap();
    let copied = copied.to_str().unwrap();
    assert!(cli(&["init-key", keys]).status.success());

    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(bytes);
        let output = child.wait_with_output().unwrap();
        for bytes in [&output.stdout, &output.stderr] {
            let text = String::from_utf8_lossy(bytes);
            assert!(!text.contains("CANARY") && !text.contains("extensionless"));
        }
        output
    };
    let good = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        serde_json::from_slice::<Value>(&output.stdout).unwrap()
    };
    let captured = cli(&[
        "synthetic-format-tree",
        at,
        "--with-profiles",
        "--",
        tree.to_str().unwrap(),
    ]);
    assert!(captured.status.success() && captured.stderr.is_empty());
    let base: Value = serde_json::from_slice(&captured.stdout).unwrap();
    assert_eq!(base["filename"]["profiles"], json!([null]));
    let references = json!([
        {"workload":9,"occurrence":0,"observed_ns":1772323200000000000_i64,"valid_from_ns":1772496000000000000_i64},
        {"workload":7,"occurrence":0,"observed_ns":1772323200000000000_i64,"valid_from_ns":1772323200000000000_i64,"valid_to_ns":1772496000000000000_i64},
        {"workload":12,"occurrence":0,"observed_ns":1772409600000000000_i64,"valid_from_ns":1772409600000000000_i64,"valid_to_ns":1772452800000000000_i64}
    ]);
    let mut frame = captured.stdout.clone();
    frame.extend_from_slice(&serde_json::to_vec_pretty(&references).unwrap());
    let bound = pipe(&["bind-format-references"], &frame);
    let bound_result = good(bound.clone());
    assert_eq!(bound_result["format"], base);
    assert_eq!(bound_result["references"][0]["workload"], 7);
    let put = ["put-format-lineage", database, keys, domain, "sample-batch"];
    assert!(!pipe(&put, &bound.stdout).status.success());
    let mut unrelated = base;
    unrelated["observed_at"] = json!("2026-02-28T00:00:00Z");
    good(pipe(
        &["put-format", database, keys, domain, "unrelated"],
        &serde_json::to_vec(&unrelated).unwrap(),
    ));
    assert!(!pipe(
        &["put-format-lineage", database, keys, domain, "unrelated"],
        &bound.stdout
    )
    .status
    .success());
    good(pipe(
        &["put-format", database, keys, domain, "sample-batch"],
        &captured.stdout,
    ));
    for _ in 0..2 {
        assert_eq!(good(pipe(&put, &bound.stdout)), json!({"stored":true}));
    }
    assert!(
        query(&["copy", database, keys, domain, copied, keys])["verified"]
            .as_bool()
            .unwrap()
    );
    let reopened = cli(&["get-format-lineage", copied, keys, domain, "sample-batch"]);
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&reopened.stdout).unwrap(),
        bound_result
    );
    let found = good(pipe(
        &["from-format-lineage", "find-evidence", "json-object"],
        &reopened.stdout,
    ));
    assert_eq!(
        found["result"]["page"]["items"].as_array().unwrap().len(),
        1
    );
    for (date, expected) in [(at, "workload.7"), ("2026-03-03T00:00:00Z", "workload.9")] {
        let impact = good(pipe(
            &[
                "from-format-lineage",
                "impact",
                "sample.00",
                "--as-of",
                date,
            ],
            &reopened.stdout,
        ));
        let reached = impact["result"]["reached"].as_array().unwrap();
        assert_eq!(reached.len(), 1);
        assert_eq!(reached[0]["id"], expected);
        assert_eq!(reached[0]["confirmed_path_found"], false);
        let report = good(pipe(
            &[
                "from-format-lineage",
                "impact-evidence",
                "potential-credential-field",
                "--as-of",
                date,
            ],
            &reopened.stdout,
        ));
        let result = &report["result"];
        assert_eq!(result["effective_at"], date);
        assert_eq!(result["workloads"].as_array().unwrap().len(), 1);
        assert_eq!(result["workloads"][0]["id"], expected);
        assert_eq!(
            result["workloads"][0]["references"][0]["confidence"],
            "declared"
        );
        assert_eq!(
            result["matched_samples"],
            json!([{"id":"sample.00","observation_id":"observation.field.00","active_references":1}])
        );
    }
    let before_capture = good(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "json-object",
            "--as-of",
            at,
            "--known-at",
            "2026-02-28T00:00:00Z",
        ],
        &reopened.stdout,
    ));
    assert_eq!(before_capture["result"]["capture_known"], false);
    assert_eq!(before_capture["result"]["matched_samples"], json!([]));
    let end = "2026-03-03T00:00:00Z";
    let compared = good(pipe(
        &[
            "from-format-lineage",
            "compare-evidence-impact",
            "potential-credential-field",
            "--from",
            at,
            "--to",
            end,
        ],
        &reopened.stdout,
    ));
    let result = &compared["result"];
    assert_eq!(result["known_at"], end);
    assert_eq!(
        result["matched_samples"],
        json!({"sample.00":"observation.field.00"})
    );
    let groups = result["workloads"].as_array().unwrap();
    assert_eq!(groups.len(), 3);
    for (id, transition, before, after) in [
        ("workload.7", "ended", 1, 0),
        ("workload.9", "began", 0, 1),
        ("workload.12", "transient", 0, 0),
    ] {
        let group = groups.iter().find(|group| group["id"] == id).unwrap();
        assert_eq!(group["active_at_start"], before);
        assert_eq!(group["active_at_end"], after);
        assert_eq!(group["references"][0]["transition"], transition);
    }
    for query in [
        &[
            "from-format-lineage",
            "impact-evidence",
            "unregistered",
            "--as-of",
            at,
        ][..],
        &[
            "from-format-lineage",
            "impact-evidence",
            "json-object",
            "--as-of",
            at,
            "extra",
        ],
        &[
            "from-format-lineage",
            "compare-evidence-impact",
            "json-object",
            "--from",
            end,
            "--to",
            at,
        ],
        &[
            "from-format-lineage",
            "compare-evidence-impact",
            "json-object",
            "--from",
            at,
            "--known-at",
            end,
        ],
        &["from-format-lineage", "impact-evidence", "json-object"],
    ] {
        let refused = pipe(query, &reopened.stdout);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
}

#[test]
fn registry_auth_details_follow_recorded_workloads_without_values() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let database = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&database, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths = ["a-CANARY", "b-CANARY", "c-CANARY"].map(|name| root.join(name));
    let encoded = data_encoding::BASE64.encode(b"fixture-user:VALUE-CANARY");
    fs::write(
        &paths[0],
        serde_json::to_vec(&json!({
            "auths": {
                "z.synthetic.invalid": {"password":"","identityToken":"${VALUE_CANARY}"},
                "a.synthetic.invalid": {"auth":encoded,"registryToken":"VALUE-CANARY"}
            },
            "credHelpers": {
                "z.synthetic.invalid":"helper-CANARY",
                "m.synthetic.invalid":"helper-CANARY",
                "unused.synthetic.invalid":""
            },
            "credsStore": "default-CANARY"
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        &paths[1],
        br#"{"legacy.synthetic.invalid":{"auth":"","email":"VALUE-CANARY"}}"#,
    )
    .unwrap();
    fs::write(&paths[2], br#"{"mode":"ordinary-CANARY"}"#).unwrap();
    let [db, keys, source] = [&database, &keys_path, &root].map(|path| path.to_str().unwrap());
    let [modern, legacy, other] = paths.each_ref().map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let at = "2099-06-03T00:00:00Z";
    let scope = [db, keys, domain, "scope"];
    query(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "scope",
        "--",
        source,
    ]);
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "scope",
        at,
        "--",
        "occ.00000",
        "modern",
        modern,
        "occ.00001",
        "legacy",
        legacy,
        "occ.00002",
        "other",
        other,
    ]);
    let pipe = |args: &[&str], input: &[u8]| {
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
    };
    let value = |output: &std::process::Output| -> Value {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let text = std::str::from_utf8(&output.stdout).unwrap();
        for forbidden in ["CANARY", "synthetic.invalid", encoded.as_str(), "path_hex"] {
            assert!(!text.contains(forbidden));
        }
        serde_json::from_str(text).unwrap()
    };
    let ns = ds_domain::graph::timestamp(at)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declarations: Vec<_> = (0..3).map(|occurrence| {
        json!({"workload": 17+occurrence, "occurrence":occurrence,"observed_ns":ns,"valid_from_ns":ns})
    }).collect();
    let attached = pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    assert!(attached.status.success());
    value(&pipe(
        &[&["put-lineage"][..], &scope].concat(),
        &attached.stdout,
    ));
    fs::rename(&root, fixture.0.join("moved")).unwrap();
    let reviewed = cli(&[
        &["review-occurrence-formats"][..],
        &scope,
        &["--with-references"],
    ]
    .concat());
    let page = value(&reviewed);
    let modern = &page["items"][0]["observation"]["sample"]["registry_auth"];
    assert_eq!(
        modern,
        &json!({
            "registry_count":3, "auth_entries":2, "registry_helpers":2, "default_helper":true,
            "entries":[
                {"auth_entry":true, "auth":4, "password":0, "identity_token":0, "registry_token":4, "helper":false},
                {"auth_entry":false,"auth":0, "password":0, "identity_token":0, "registry_token":0, "helper":true},
                {"auth_entry":true, "auth":0, "password":1, "identity_token":2, "registry_token":0, "helper":true}
            ]
        })
    );
    let legacy = &page["items"][1]["observation"]["sample"]["registry_auth"];
    assert_eq!(legacy["registry_count"], 1);
    assert_eq!(legacy["entries"][0]["auth"], 1);
    assert_eq!(legacy["registry_helpers"], 0);
    assert!(page["items"][2]["observation"]["sample"]["registry_auth"].is_null());
    let impact = value(&pipe(
        &[
            "from-occurrence-format-review",
            "impact",
            "registry-auth-json",
            "--as-of",
            at,
        ],
        &reviewed.stdout,
    ));
    assert_eq!(impact["result"]["workloads"], json!([17]));
    assert_eq!(
        &impact["result"]["occurrences"][0]["sample"]["registry_auth"],
        modern
    );
    assert!(cli(&["verify", db, keys, domain]).status.success());
}

#[test]
fn config_formats_replay_inline_and_external_evidence_under_the_same_workload_contract() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let tree = fixture.0.join("source");
    let database = fixture.0.join("db");
    let keys = fixture.0.join("keys");
    for path in [&tree, &database, &keys] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let fixture = include_bytes!("../../../fixtures/registry-auth-json-v1.json");
    fs::write(tree.join("00-source-canary"), fixture).unwrap();
    fs::write(
        tree.join("01-source-canary"),
        br#"{"credHelpers":{"private-registry.invalid":"CANARY-helper"}}"#,
    )
    .unwrap();
    fs::write(
        tree.join("02-source-canary"),
        b"[Service]\nEnvironment=\"API_TOKEN=unit-literal-canary\"\n",
    )
    .unwrap();
    fs::write(
        tree.join("03-source-canary"),
        b"[Service]\nLoadCredential=unit-id-canary:/fixture/unit-path-canary.sock\n",
    )
    .unwrap();
    fs::write(
        tree.join("04-source-canary"),
        b"services:\n  yaml-service-canary:\n    image: example.invalid/fixture\n    environment: [APP_TOKEN=$$compose-shape-canary]\n",
    )
    .unwrap();
    fs::write(
        tree.join("05-source-canary"),
        br#"{"services":{"json-service-canary":{"build":{"args":["APP_TOKEN"]},"secrets":[{"source":"compose-secret-canary"}]}}}"#,
    )
    .unwrap();
    fs::write(
        tree.join("06-source-canary"),
        b"ARG BUILD_PASSWORD=docker-arg-canary\nFROM scratch AS final\nENV APP_TOKEN=\"docker-env-canary\"\n",
    )
    .unwrap();
    fs::write(
        tree.join("07-source-canary"),
        b"FROM scratch\nRUN --mount=type=secret,id=docker-mount-canary true\n",
    )
    .unwrap();
    let verify = |out: std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for forbidden in [
            "source-canary",
            "CANARY-helper",
            "registry.invalid",
            "Zml4dHVyZS11c2Vy",
            "unit-literal-canary",
            "unit-id-canary",
            "unit-path-canary",
            "yaml-service-canary",
            "json-service-canary",
            "compose-shape-canary",
            "compose-secret-canary",
            "APP_TOKEN",
            "docker-arg-canary",
            "docker-env-canary",
            "docker-mount-canary",
        ] {
            assert!(!text.contains(forbidden));
        }
        serde_json::from_str::<Value>(text).unwrap()
    };
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    let at = "2026-03-01T00:00:00Z";
    let domain = "domain.synthetic";
    let captured = cli(&["synthetic-format-tree", at, "--", tree.to_str().unwrap()]);
    let base = verify(captured.clone());
    assert_eq!(
        base["samples"],
        json!([
            ["registry_auth_json", true],
            ["registry_auth_json", true],
            ["systemd_service", true],
            ["systemd_service", true],
            ["compose_manifest", true],
            ["compose_manifest", true],
            ["dockerfile", true],
            ["dockerfile", true]
        ])
    );
    assert_eq!(base["rule_version"], ds_domain::formats::RULE_VERSION);
    assert_eq!(
        base["credential_value_kinds"],
        json!([4, 2, 4, 2, 4, 2, 4, 2])
    );
    let mut stale = base.clone();
    stale["rule_version"] = json!(20);
    assert!(
        ds_domain::formats::FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none()
    );
    assert!(
        ds_domain::formats::FormatEvidence::from_rule_id("format.v20.compose-manifest").is_none()
    );
    stale["rule_version"] = json!(21);
    assert!(
        ds_domain::formats::FormatSnapshot::decode(&serde_json::to_vec(&stale).unwrap()).is_none()
    );
    assert!(ds_domain::formats::FormatEvidence::from_rule_id("format.v21.dockerfile").is_none());
    let keys = keys.to_str().unwrap();
    let db = database.to_str().unwrap();
    assert!(cli(&["init-key", keys]).status.success());
    verify(pipe(
        &["put-format", db, keys, domain, "credential-batch"],
        &captured.stdout,
    ));
    let mut frame = captured.stdout;
    let refs: Vec<_> = (0..8)
        .map(|occurrence| {
            json!({
                "workload": occurrence + 3, "occurrence": occurrence,
                "observed_ns": 1772323200000000000i64, "valid_from_ns": 1772323200000000000i64
            })
        })
        .collect();
    frame.extend_from_slice(&serde_json::to_vec(&refs).unwrap());
    let bound = pipe(&["bind-format-references"], &frame);
    verify(bound.clone());
    verify(pipe(
        &["put-format-lineage", db, keys, domain, "credential-batch"],
        &bound.stdout,
    ));
    let reopened = cli(&["get-format-lineage", db, keys, domain, "credential-batch"]);
    assert_eq!(verify(reopened.clone()), verify(bound));
    for (label, ids) in [
        (
            "credential-value-literal",
            ["workload.3", "workload.5", "workload.7", "workload.9"],
        ),
        (
            "credential-value-reference",
            ["workload.10", "workload.4", "workload.6", "workload.8"],
        ),
    ] {
        let output = verify(pipe(
            &[
                "from-format-lineage",
                "impact-evidence",
                label,
                "--as-of",
                at,
            ],
            &reopened.stdout,
        ));
        let workloads = output["result"]["workloads"].as_array().unwrap();
        assert_eq!(
            workloads
                .iter()
                .map(|workload| workload["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ids
        );
        assert_eq!(
            output["result"]["credential_coverage"],
            json!({"observed":4,"no_match":4,"unassessed":0})
        );
    }
    let found = verify(pipe(
        &["from-format-lineage", "find-evidence", "registry-auth-json"],
        &reopened.stdout,
    ));
    assert_eq!(
        found["result"]["page"]["items"].as_array().unwrap().len(),
        2
    );
    let found = verify(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "systemd-service",
            "--as-of",
            at,
        ],
        &reopened.stdout,
    ));
    assert_eq!(found["result"]["workloads"][0]["id"], "workload.5");
    assert_eq!(found["result"]["workloads"][1]["id"], "workload.6");
    assert_eq!(found["result"]["workloads"].as_array().unwrap().len(), 2);
    let compose = verify(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "compose-manifest",
            "--as-of",
            at,
        ],
        &reopened.stdout,
    ));
    let workloads = compose["result"]["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 2);
    assert_eq!(workloads[0]["id"], "workload.7");
    assert_eq!(workloads[1]["id"], "workload.8");
    let dockerfiles = verify(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "dockerfile",
            "--as-of",
            at,
        ],
        &reopened.stdout,
    ));
    let workloads = dockerfiles["result"]["workloads"].as_array().unwrap();
    assert_eq!(workloads.len(), 2);
    assert_eq!(workloads[0]["id"], "workload.10");
    assert_eq!(workloads[1]["id"], "workload.9");
}

#[test]
fn compose_environment_files_replay_declared_workload_impact() {
    use ds_domain::{formats::lineage::FormatLineage, graph::Confidence};
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let source = fixture.0.join("selected-canary");
    fs::write(&source, b"APP_PASSWORD=credential-value-canary\n").unwrap();
    let also = fixture.0.join("absolute-canary");
    fs::write(&also, b"APP_PASSWORD=second-value-canary\n").unwrap();
    fs::write(
        fixture.0.join("unselected-canary"),
        b"APP_TOKEN=unselected-canary\n",
    )
    .unwrap();
    let manifest = fixture.0.join("manifest-canary");
    let document = format!(
        r#"services:
  alpha-canary:
    image: synthetic
    secrets: [shared-canary]
    env_file:
      - {{path: ./selected-canary, required: false}}
      - selected-canary
      - unselected-canary
      - {{path: missing-canary, required: false}}
      - ../escape-canary
      - '${{LOOKUP_CANARY}}'
      - {{path: selected-canary, required: 'false'}}
      - {{path: selected-canary, unsupported: true}}
  beta-canary:
    image: synthetic
    env_file: '{}'
  gamma-canary:
    image: synthetic
    extends: {{service: other-canary}}
    env_file: selected-canary
secrets:
  shared-canary: {{file: selected-canary}}
"#,
        also.display()
    );
    fs::write(&manifest, &document).unwrap();
    let [manifest, source, also] = [&manifest, &source, &also].map(|path| path.to_str().unwrap());
    let accepted = |output: std::process::Output| {
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        let report = std::str::from_utf8(&output.stdout).unwrap();
        assert!(!report.contains("canary") && !report.contains("LOOKUP"));
        output.stdout
    };
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let capture = |at| {
        accepted(cli(&[
            "synthetic-compose-lineage",
            at,
            "--include-environment-files",
            "--include-secret-mounts",
            manifest,
            "--",
            source,
            also,
        ]))
    };
    let at = "2026-03-01T00:00:00Z";
    let before = capture(at);
    let record: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(record["schema_version"], 8);
    assert_eq!(record["references"].as_array().unwrap().len(), 2);
    assert_eq!(
        record["compose_environment"],
        json!({
            "services":[
                {"unmatched_required":1,"unmatched_optional":1,"deferred":4},
                {"unmatched_required":0,"unmatched_optional":0,"deferred":0},
                {"unmatched_required":0,"unmatched_optional":0,"deferred":1}
            ],
            "bindings":[
                {"workload":1,"occurrence":1,"requirement":"required"},
                {"workload":2,"occurrence":2,"requirement":"required"}
            ]
        })
    );
    let graph = FormatLineage::decode(&before).unwrap().graph().unwrap();
    for (workload, sample) in [("workload.1", "sample.01"), ("workload.2", "sample.02")] {
        let graph = graph.graph();
        let edges: Vec<_> = graph
            .relationships
            .iter()
            .filter(|edge| edge.from_id == workload && edge.to_id == sample)
            .collect();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].confidence, Confidence::Declared);
        let has_rule = |rule| {
            graph.observations.iter().any(|observation| {
                edges[0].observation_ids.contains(&observation.id) && observation.rule_id == rule
            })
        };
        assert!(has_rule("synthetic.compose-required-environment-file.v1"));
        assert_eq!(
            has_rule("synthetic.compose-service-secret-file.v1"),
            workload == "workload.1"
        );
    }
    for (field, invalid) in [
        ("/schema_version", json!(7)),
        ("/compose_environment/services/0/deferred", json!(128)),
        ("/compose_environment/bindings/0/occurrence", json!(0)),
        ("/compose_environment/bindings/0/workload", json!(4)),
        ("/compose_environment/bindings/0", json!([1, 1, "required"])),
        (
            "/compose_environment/bindings/1",
            record["compose_environment"]["bindings"][0].clone(),
        ),
    ] {
        let mut tampered = record.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut tampered = record.clone();
    tampered["compose_environment"]["bindings"][0]["path"] = json!("CANARY");
    let out = pipe(
        &["from-format-lineage", "compose-coverage"],
        &serde_json::to_vec(&tampered).unwrap(),
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));

    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "compose-env",
    ];
    let base = accepted(pipe(&["from-format-lineage", "snapshot"], &before));
    accepted(pipe(&[&["put-format"][..], &catalog].concat(), &base));
    accepted(pipe(
        &[&["put-format-lineage"][..], &catalog].concat(),
        &before,
    ));
    let reopened = accepted(pipe(&[&["get-format-lineage"][..], &catalog].concat(), b""));
    assert_eq!(before, reopened);
    let impact: Value = serde_json::from_slice(&accepted(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "credential-value-literal",
            "--as-of",
            at,
        ],
        &reopened,
    )))
    .unwrap();
    let workloads = impact["result"]["workloads"].as_array().unwrap();
    assert_eq!(
        workloads
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["workload.1", "workload.2"]
    );

    fs::write(manifest, document.replace("      - selected-canary\n", "")).unwrap();
    let after = capture("2026-03-02T00:00:00Z");
    let mut records = [reopened, after].concat();
    records.extend_from_slice(
        br#"{"services":[{"earlier":1,"later":1}],"targets":[{"earlier":1,"later":1}]}"#,
    );
    let report: Value = serde_json::from_slice(&accepted(pipe(
        &["compare-compose-lineages", "changes"],
        &records,
    )))
    .unwrap();
    let change = &report["result"]["references"][0];
    assert_eq!(change["status"], "recorded_at_both");
    assert_eq!(change["usage_changed"], true);
    assert_eq!(change["earlier"]["environment_file"], "required");
    assert_eq!(change["later"]["environment_file"], "optional");
    assert_eq!(change["later"]["usage"], "service");
    let comparison = accepted(pipe(&["compare-compose-lineages", "snapshot"], &records));
    accepted(pipe(
        &[&["put-compose-lineage-comparison"][..], &catalog].concat(),
        &comparison,
    ));
    let persisted = accepted(pipe(
        &[&["get-compose-lineage-comparison"][..], &catalog].concat(),
        b"",
    ));
    let replayed = accepted(pipe(
        &["from-compose-lineage-comparison", "changes"],
        &persisted,
    ));
    assert_eq!(serde_json::from_slice::<Value>(&replayed).unwrap(), report);
}

#[test]
fn compose_secret_mounts_trace_selected_sources_and_replay_counts() {
    use ds_domain::formats::lineage::FormatLineage;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let manifest = fixture.0.join("manifest-canary");
    let recipe = fixture.0.join("recipe-canary");
    let first_source = fixture.0.join("a-canary");
    let second_source = fixture.0.join("b-canary");
    let plain = fixture.0.join("plain-canary");
    fs::write(&first_source, b"value-canary-a\n").unwrap();
    fs::write(&second_source, b"value-canary-b\n").unwrap();
    fs::write(
        &plain,
        b"FROM scratch\nRUN --mount=type=secret,id='unterminated\n",
    )
    .unwrap();
    fs::write(&manifest, concat!(
        "services:\n",
        "  alpha-canary:\n    build:\n      dockerfile: recipe-canary\n",
        "      secrets: [{source: source-a, target: alias-canary}, short-canary, unavailable-canary]\n",
        "  beta-canary:\n    build:\n      dockerfile: recipe-canary\n",
        "      secrets: [{source: source-b, target: alias-canary}, {source: source-a, target: ambiguous-canary}, {source: source-b, target: ambiguous-canary}]\n",
        "  delta-canary:\n    build: {dockerfile: recipe-canary, secrets: [{source: source-a, target: '$GRANT'}]}\n",
        "  gamma-canary:\n    build: {dockerfile: plain-canary, secrets: [short-canary]}\n",
        "  omega-canary:\n    build: https://canary.invalid/repo\n",
        "secrets:\n",
        "  source-a: {file: a-canary}\n",
        "  source-b: {file: b-canary}\n",
        "  short-canary: {file: a-canary}\n",
        "  unavailable-canary: {file: unselected-canary}\n",
    )).unwrap();
    let both = "RUN --mount=type=secret,id=alias-canary --mount=type=secret,target=/run/secrets/alias-canary true\n";
    let commands = concat!(
        "RUN --mount=type=secret,id=short-canary true\n",
        "RUN --mount=type=secret,id=unavailable-canary true\n",
        "RUN --mount=type=secret,id=undeclared-canary true\n",
        "RUN --mount=type=secret,id=$LOOKUP true\n",
        "RUN --mount=type=secret,id=ambiguous-canary true\n",
        "RUN --mount=type=ssh,id=excluded-canary true\n",
        "RUN cat <<END\nRUN --mount=type=secret,id=ignored-canary true\nEND\n",
    );
    fs::write(&recipe, format!("FROM scratch\n{both}{commands}")).unwrap();
    let [manifest, recipe, a, b, plain] =
        [&manifest, &recipe, &first_source, &second_source, &plain]
            .map(|path| path.to_str().unwrap());
    let accepted = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let report = std::str::from_utf8(&output.stdout).unwrap();
        assert!(
            !report.contains("canary") && !report.contains("LOOKUP") && !report.contains("GRANT")
        );
        output.stdout
    };
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let at = "2026-03-01T00:00:00Z";
    let later_at = "2026-03-02T00:00:00Z";
    let before = accepted(cli(&[
        "synthetic-compose-lineage",
        at,
        "--include-secret-mounts",
        manifest,
        "--",
        recipe,
        a,
        b,
        plain,
    ]));
    let record: Value = serde_json::from_slice(&before).unwrap();
    assert_eq!(record["schema_version"], 7);
    assert_eq!(
        record["compose_mounts"],
        json!({
            "services":[
                {"assessed":true,"undeclared":2,"unavailable_source":1,"deferred":1},
                {"assessed":true,"undeclared":3,"unavailable_source":0,"deferred":2},
                {"assessed":true,"undeclared":0,"unavailable_source":0,"deferred":7},
                {"assessed":false,"undeclared":0,"unavailable_source":0,"deferred":0},
                {"assessed":false,"undeclared":0,"unavailable_source":0,"deferred":0}
            ],
            "bindings":[{"workload":1,"occurrence":2,"mounts":3},{"workload":2,"occurrence":3,"mounts":2}]
        })
    );
    let graph = FormatLineage::decode(&before).unwrap().graph().unwrap();
    for (workload, source) in [("workload.1", "sample.02"), ("workload.2", "sample.03")] {
        let edge = graph
            .graph()
            .relationships
            .iter()
            .find(|edge| edge.from_id == workload && edge.to_id == source)
            .unwrap();
        assert!(graph.graph().observations.iter().any(|observation| {
            edge.observation_ids.contains(&observation.id)
                && observation.rule_id == "synthetic.compose-dockerfile-secret-mount.v1"
        }));
    }
    for (field, invalid) in [
        ("/schema_version", json!(6)),
        ("/compose_mounts/services/0/assessed", json!(false)),
        ("/compose_mounts/services/3/assessed", json!(true)),
        ("/compose_mounts/services/4/assessed", json!(true)),
        ("/compose_mounts/bindings/0/occurrence", json!(1)),
        ("/compose_mounts/bindings/0/mounts", json!(0)),
        ("/compose_mounts/bindings/0/mounts", json!(257)),
        (
            "/compose_mounts/bindings/0",
            record["compose_mounts"]["bindings"][1].clone(),
        ),
    ] {
        let mut tampered = record.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }

    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "mounts",
    ];
    let base = accepted(pipe(&["from-format-lineage", "snapshot"], &before));
    accepted(pipe(&[&["put-format"][..], &catalog].concat(), &base));
    accepted(pipe(
        &[&["put-format-lineage"][..], &catalog].concat(),
        &before,
    ));
    let reopened = accepted(pipe(&[&["get-format-lineage"][..], &catalog].concat(), b""));
    assert_eq!(reopened, before);
    let coverage: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "compose-coverage"],
        &reopened,
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["compose_mounts"],
        record["compose_mounts"]
    );

    fs::write(recipe, format!("FROM scratch\n{commands}")).unwrap();
    let after = accepted(cli(&[
        "synthetic-compose-lineage",
        later_at,
        "--include-secret-mounts",
        manifest,
        "--",
        b,
        recipe,
        a,
        plain,
    ]));
    let alignment = serde_json::to_vec(&json!({
        "services": (1..=5).map(|service| json!({"earlier":service,"later":service})).collect::<Vec<_>>(),
        "targets":[{"earlier":1,"later":2},{"earlier":2,"later":3},{"earlier":3,"later":1},{"earlier":4,"later":4}],
    })).unwrap();
    let comparison = accepted(pipe(
        &["compare-compose-lineages", "snapshot"],
        &[&before[..], &after, &alignment].concat(),
    ));
    accepted(pipe(
        &[&["put-compose-lineage-comparison"][..], &catalog].concat(),
        &comparison,
    ));
    let restored = accepted(pipe(
        &[&["get-compose-lineage-comparison"][..], &catalog].concat(),
        b"",
    ));
    assert_eq!(restored, comparison);
    let compared: Value = serde_json::from_slice(&accepted(pipe(
        &["from-compose-lineage-comparison", "changes"],
        &restored,
    )))
    .unwrap();
    let changed = compared["result"]["references"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|edge| edge["mount_count_changed"] == true)
        .map(|edge| {
            (
                edge["earlier"]["secret_mounts"].as_u64().unwrap(),
                edge["later"]["secret_mounts"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(changed, [(3, 1), (2, 0)]);
    let older_mode = accepted(cli(&[
        "synthetic-compose-lineage",
        later_at,
        "--include-build-files",
        manifest,
        "--",
        b,
        recipe,
        a,
        plain,
    ]));
    let rejected = pipe(
        &["compare-compose-lineages", "changes"],
        &[&before[..], &older_mode, &alignment].concat(),
    );
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
}

#[test]
fn compose_build_lineage_replays_selected_recipes_and_their_coverage() {
    use ds_domain::formats::lineage::FormatLineage;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let project = fixture.0.join("project-canary");
    let db = fixture.0.join("catalog");
    for path in [&project, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let manifest = fixture.0.join("manifest-canary");
    let default_recipe = project.join("Dockerfile");
    let alternate = project.join("recipe-canary");
    let text = fixture.0.join("other-canary");
    fs::write(
        &default_recipe,
        b"ARG BUILD_PASSWORD=value-canary\nFROM scratch\n",
    )
    .unwrap();
    fs::write(
        &alternate,
        b"FROM scratch\nRUN --mount=type=secret,id=mount-canary true\n",
    )
    .unwrap();
    fs::write(&text, b"unrecognized build text").unwrap();
    let source = concat!(
        "services:\n",
        "  alpha-canary:\n    build: ./project-canary/\n",
        "  beta-canary:\n    build: {context: ./project-canary, dockerfile: recipe-canary}\n",
        "    secrets: [fixture]\n",
        "  delta-canary:\n    build: {context: 'ssh://canary.invalid/repo', dockerfile: other-canary}\n",
        "  epsilon-canary:\n    image: example.invalid/lab\n    extends: {file: extends-canary, service: missing}\n",
        "  gamma-canary:\n    build: {dockerfile: other-canary}\n",
        "  iota-canary:\n    build: {context: ./project-canary, dockerfile: unselected-canary}\n",
        "  kappa-canary:\n    image: example.invalid/lab\n",
        "  omega-canary:\n    build: {dockerfile_inline: 'FROM inline-canary'}\n",
        "  pi-canary:\n    build: '$BUILD_CONTEXT_CANARY'\n",
        "  zeta-canary:\n    build: {context: ./project-canary, dockerfile: ../other-canary}\n",
        "secrets:\n  fixture: {file: project-canary/recipe-canary}\n",
    );
    fs::write(&manifest, source).unwrap();
    let [manifest, primary, alternate, text] =
        [&manifest, &default_recipe, &alternate, &text].map(|path| path.to_str().unwrap());
    let at = "2026-03-01T00:00:00Z";
    let later_at = "2026-03-02T00:00:00Z";
    let accepted = |output: std::process::Output| {
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let report = std::str::from_utf8(&output.stdout)
            .unwrap()
            .to_ascii_lowercase();
        assert!(!report.contains("canary") && !report.contains("build_password"));
        output.stdout
    };
    let capture = |date, first, second| {
        accepted(cli(&[
            "synthetic-compose-lineage",
            date,
            "--include-build-files",
            manifest,
            "--",
            first,
            second,
            text,
        ]))
    };
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let first = capture(at, primary, alternate);
    let record: Value = serde_json::from_slice(&first).unwrap();
    assert_eq!(record["schema_version"], 6);
    assert_eq!(
        record["compose_builds"],
        json!([
            {"state":"selected","occurrence":1}, {"state":"selected","occurrence":2},
            {"state":"deferred"}, {"state":"deferred"}, {"state":"selected","occurrence":3},
            {"state":"unselected"}, {"state":"absent"}, {"state":"deferred"},
            {"state":"deferred"}, {"state":"deferred"},
        ])
    );
    let lineage = FormatLineage::decode(&first).unwrap();
    let graph = lineage.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 3);
    let edge = graph
        .graph()
        .relationships
        .iter()
        .find(|edge| edge.from_id == "workload.2")
        .unwrap();
    let rules: Vec<_> = graph
        .graph()
        .observations
        .iter()
        .filter(|observation| edge.observation_ids.contains(&observation.id))
        .map(|observation| observation.rule_id.as_str())
        .collect();
    assert!(rules.contains(&"synthetic.compose-dockerfile.v1"));
    assert!(rules.contains(&"synthetic.compose-service-secret-file.v1"));
    for (field, invalid) in [
        ("/schema_version", json!(5)),
        ("/compose_builds", json!([])),
        ("/compose_builds/0/occurrence", json!(0)),
        ("/compose_builds/0/occurrence", json!(4)),
        ("/compose_builds/0", json!({"state":"selected"})),
        (
            "/compose_builds/2",
            json!({"state":"deferred","occurrence":1}),
        ),
        ("/references/0/observed_ns", json!(1772409600000000000i64)),
    ] {
        let mut tampered = record.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }

    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "builds",
    ];
    let base = accepted(pipe(&["from-format-lineage", "snapshot"], &first));
    accepted(pipe(&[&["put-format"][..], &catalog].concat(), &base));
    accepted(pipe(
        &[&["put-format-lineage"][..], &catalog].concat(),
        &first,
    ));
    let reopened = accepted(pipe(&[&["get-format-lineage"][..], &catalog].concat(), b""));
    assert_eq!(first, reopened);
    let coverage: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "compose-coverage"],
        &reopened,
    )))
    .unwrap();
    assert_eq!(
        coverage["result"]["compose_builds"],
        record["compose_builds"]
    );
    assert_eq!(coverage["result"]["matched_references"], 3);
    let impact: Value = serde_json::from_slice(&accepted(pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "dockerfile",
            "--as-of",
            at,
        ],
        &reopened,
    )))
    .unwrap();
    let workloads = impact["result"]["workloads"].as_array().unwrap();
    assert_eq!(
        workloads
            .iter()
            .map(|value| value["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["workload.1", "workload.2"]
    );

    fs::write(manifest, source.replace("    secrets: [fixture]\n", "")).unwrap();
    fs::write(primary, b"ARG BUILD_PASSWORD=\nFROM scratch\n").unwrap();
    let second = capture(later_at, alternate, primary);
    let alignment = serde_json::to_vec(&json!({
        "services": (1..=10).map(|service| json!({"earlier":service,"later":service})).collect::<Vec<_>>(),
        "targets": [
            {"earlier":1,"later":2},{"earlier":2,"later":1},{"earlier":3,"later":3}
        ],
    })).unwrap();
    let pair = [&first[..], &second, &alignment].concat();
    let portable = accepted(pipe(&["compare-compose-lineages", "snapshot"], &pair));
    accepted(pipe(
        &[&["put-compose-lineage-comparison"][..], &catalog].concat(),
        &portable,
    ));
    let restored = accepted(pipe(
        &[&["get-compose-lineage-comparison"][..], &catalog].concat(),
        b"",
    ));
    assert_eq!(restored, portable);
    let comparison: Value = serde_json::from_slice(&accepted(pipe(
        &["from-compose-lineage-comparison", "changes"],
        &restored,
    )))
    .unwrap();
    let result = &comparison["result"];
    let changed = result["references"]
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["earlier"]["service"] == 2)
        .unwrap();
    assert_eq!(changed["usage_changed"], true);
    assert_eq!(changed["earlier"]["usage"], "service");
    assert_eq!(changed["earlier"]["dockerfile"], true);
    assert_eq!(
        changed["later"],
        json!({"service":2,"target":1,"dockerfile":true})
    );
    assert_eq!(result["target_evidence"].as_array().unwrap().len(), 3);
    let legacy = accepted(cli(&[
        "synthetic-compose-lineage",
        later_at,
        manifest,
        "--",
        alternate,
        primary,
        text,
    ]));
    let rejected = pipe(
        &["compare-compose-lineages", "changes"],
        &[&first[..], &legacy, &alignment].concat(),
    );
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
}

#[test]
fn compose_lineage_resolves_only_selected_static_secret_files() {
    use ds_domain::{
        formats::lineage::FormatLineage,
        graph::{Confidence, Method},
    };
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let project = fixture.0.join("project");
    let data = project.join("data");
    let db = fixture.0.join("catalog");
    for path in [&project, &data, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let manifest = project.join("manifest-canary");
    let shared = data.join("shared-canary");
    let build = data.join("build-canary");
    let other = data.join("other-canary");
    let link = data.join("link-canary");
    fs::write(&shared, br#"{"token":"value-canary"}"#).unwrap();
    fs::write(&build, b"build-value-canary").unwrap();
    fs::write(&other, br#"{"token":"unused-value-canary"}"#).unwrap();
    symlink(&other, &link).unwrap();
    let [manifest, shared, build, other, link] =
        [&manifest, &shared, &build, &other, &link].map(|path| path.to_str().unwrap());
    fs::write(
        manifest,
        format!(
            "services:\n\
             \x20 zeta-canary:\n\
             \x20   image: example.invalid/lab\n\
             \x20   secrets: [shared, no-definition-canary, env-source, '$LOOKUP']\n\
             \x20 alpha-canary:\n\
             \x20   build:\n\
             \x20     context: .\n\
             \x20     secrets: [{{source: shared}}, build-only, unselected]\n\
             \x20   secrets: [shared, {{source: shared-alias, target: path-canary}}, external-one, dynamic-file, parent-path]\n\
             secrets:\n\
             \x20 shared: {{file: ./data/shared-canary}}\n\
             \x20 shared-alias: {{file: data/shared-canary}}\n\
             \x20 build-only: {{file: {build}}}\n\
             \x20 unselected: {{file: data/link-canary}}\n\
             \x20 env-source: {{environment: FIXTURE_TOKEN}}\n\
             \x20 external-one: {{external: true}}\n\
             \x20 dynamic-file: {{file: '$DIR/file-canary'}}\n\
             \x20 parent-path: {{file: data/../data/shared-canary}}\n"
        ),
    )
    .unwrap();
    let at = "2026-03-01T00:00:00Z";
    let args = ["synthetic-compose-lineage", at, manifest, "--"];
    let output = cli(&[&args[..], &[shared, build, other]].concat());
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let wire = output.stdout;
    assert!(!String::from_utf8_lossy(&wire).contains("canary"));
    let record: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(record["schema_version"], 5);
    assert_eq!(
        record["format"]["samples"][0],
        json!(["compose_manifest", true])
    );
    assert_eq!(
        record["compose_secrets"],
        json!({
            "services":[
                {
                    "service":{"missing_definition":0,"unselected_file":0,"deferred":3},
                    "build":{"missing_definition":0,"unselected_file":1,"deferred":0}
                },
                {
                    "service":{"missing_definition":1,"unselected_file":0,"deferred":2},
                    "build":{"missing_definition":0,"unselected_file":0,"deferred":0}
                }
            ],
            "bindings":[
                {"workload":1,"occurrence":1,"usage":"service_and_build"},
                {"workload":2,"occurrence":1,"usage":"service"},
                {"workload":1,"occurrence":2,"usage":"build"}
            ]
        })
    );
    let lineage = FormatLineage::decode(&wire).unwrap();
    let graph = lineage.graph().unwrap();
    assert_eq!(graph.graph().relationships.len(), 3);
    assert!(graph.graph().relationships.iter().all(|edge| {
        edge.confidence == Confidence::Declared
            && edge
                .observation_ids
                .iter()
                .any(|id| id.starts_with("observation.compose-source."))
    }));
    assert!(graph.graph().observations.iter().any(|observation| {
        observation.method == Method::StaticReference
            && observation.rule_id == "synthetic.compose-service-and-build-secret-file.v1"
    }));
    for (field, invalid) in [
        ("/compose_secrets/services", json!([])),
        ("/compose_secrets/services/0/build/deferred", json!(128)),
        ("/compose_secrets/bindings/0/occurrence", json!(0)),
        ("/compose_secrets/bindings/0/workload", json!(33)),
        ("/compose_secrets/bindings/0/usage", json!("canary")),
        ("/compose_secrets/bindings/0", json!([1, 1, "build"])),
        (
            "/compose_secrets/bindings/0",
            record["compose_secrets"]["bindings"][1].clone(),
        ),
        ("/format/samples/0", json!(["json_object", true])),
        ("/format/credential_value_kinds/0", json!(4)),
        ("/references/0/observed_ns", json!(1772409600000000000i64)),
        ("/schema_version", json!(1)),
    ] {
        let mut tampered = record.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }

    let refuse = cli(&[&args[..], &[link]].concat());
    assert_eq!(refuse.status.code(), Some(1));
    assert!(refuse.stdout.is_empty());
    fs::write(
        manifest,
        br#"{"services":{"app":{"image":"example.invalid/lab","secrets":["key"]}},"secrets":{"key":{"file":"data/shared-canary"}}}"#,
    )
    .unwrap();
    let empty = query(&args);
    assert_eq!(empty["references"], json!([]));
    assert_eq!(
        empty["compose_secrets"]["services"][0]["service"]["unselected_file"],
        1
    );
    let matched = query(&[&args[..], &[shared]].concat());
    assert_eq!(matched["compose_secrets"]["bindings"][0]["occurrence"], 1);

    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
        output.stdout
    };
    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "compose",
    ];
    let base = pipe(&["from-format-lineage", "snapshot"], &wire);
    pipe(&[&["put-format"][..], &catalog].concat(), &base);
    pipe(&[&["put-format-lineage"][..], &catalog].concat(), &wire);
    let reopened = pipe(&[&["get-format-lineage"][..], &catalog].concat(), b"");
    assert_eq!(reopened, wire);
    let coverage: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage", "compose-coverage"],
        &reopened,
    ))
    .unwrap();
    assert_eq!(
        coverage["result"]["compose_secrets"],
        record["compose_secrets"]
    );
    assert_eq!(coverage["result"]["matched_references"], 3);
    let impact: Value = serde_json::from_slice(&pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "json-object",
            "--as-of",
            at,
        ],
        &reopened,
    ))
    .unwrap();
    let workloads = impact["result"]["workloads"].as_array().unwrap();
    assert_eq!(
        workloads
            .iter()
            .map(|row| row["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["workload.1", "workload.2"]
    );
}

#[test]
fn compose_comparison_replays_usage_changes_from_the_encrypted_catalog() {
    use ds_domain::formats::lineage::compose_comparison::Comparison;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "compose-pair",
    ];
    let input: Value = serde_json::from_slice(include_bytes!(
        "../../../fixtures/compose-lineage-comparison-v1.json"
    ))
    .unwrap();
    let mut records = Vec::new();
    for field in ["earlier", "later", "alignment"] {
        records.extend(serde_json::to_vec(&input[field]).unwrap());
        records.push(b'\n');
    }

    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let accepted = |args: &[&str], data: &[u8]| {
        let output = pipe(args, data);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let pair = accepted(&["compare-compose-lineages", "snapshot"], &records);
    let original = accepted(&["compare-compose-lineages", "changes"], &records);
    assert!(Comparison::decode(&pair).is_some());
    let put = [&["put-compose-lineage-comparison"][..], &catalog].concat();
    for _ in 0..2 {
        assert_eq!(accepted(&put, &pair), b"{\"stored\":true}\n");
    }
    let mut different = input.clone();
    different["alignment"]["targets"] = json!([]);
    let conflict = pipe(&put, &serde_json::to_vec(&different).unwrap());
    assert_eq!(conflict.status.code(), Some(1));
    assert!(conflict.stdout.is_empty());

    let reopened = accepted(
        &[&["get-compose-lineage-comparison"][..], &catalog].concat(),
        b"",
    );
    assert_eq!(reopened, pair);
    assert_eq!(
        accepted(&["from-compose-lineage-comparison", "changes"], &reopened),
        original
    );
    let report: Value = serde_json::from_slice(&original).unwrap();
    let references = report["result"]["references"].as_array().unwrap();
    assert_eq!(references[0]["status"], "recorded_at_both");
    assert_eq!(references[0]["usage_changed"], true);
    assert_eq!(references[0]["earlier"]["usage"], "service");
    assert_eq!(references[0]["later"]["usage"], "service_and_build");
    assert_eq!(references[0]["later"]["target"], 3);
    assert_eq!(references[0]["later"]["service"], 2);
    assert_eq!(references[1]["status"], "recorded_earlier_only");
    assert_eq!(references[2]["status"], "unpaired_earlier");
    assert!(references
        .iter()
        .any(|reference| reference["status"] == "recorded_later_only"));
    let targets = report["result"]["target_evidence"].as_array().unwrap();
    assert_eq!(targets.len(), 3);
    assert_eq!(
        targets[0]["credential_evidence_changes"][1]["label"],
        "credential-value-empty"
    );
    let list = query(&[&["list-compose-lineage-comparisons"][..], &catalog[..3]].concat());
    assert_eq!(list["runs"][0]["run"], "compose-pair");
    assert_eq!(list["runs"][0]["paired_targets"], 3);
    let list = query(&[&["list-compose-lineage-comparisons"][..], &catalog].concat());
    assert_eq!(list["runs"], json!([]));
}

#[test]
fn sealed_systemd_lineage_binds_only_selected_absolute_targets() {
    use ds_domain::formats::lineage::FormatLineage;
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let unit = fixture.0.join("service-canary");
    let other_unit = fixture.0.join("other-service-canary");
    let target = fixture.0.join("target-canary");
    let other = fixture.0.join("other-target-canary");
    let alias = fixture.0.join("link-canary");
    fs::write(&target, br#"{"token":"test-value-canary"}"#).unwrap();
    fs::write(&other, b"synthetic unused-canary").unwrap();
    symlink(&target, &alias).unwrap();
    let [unit, other_unit, target, other, alias] =
        [&unit, &other_unit, &target, &other, &alias].map(|path| path.to_str().unwrap());
    fs::write(unit, format!("[Service]\nLoadCredential=first:{target}\nLoadCredentialEncrypted=duplicate:{target}\nLoadCredential=alias:{alias}\nLoadCredential=dynamic:%d/fixture\nImportCredential=fixture.*\n")).unwrap();
    fs::write(other_unit, format!("[Service]\nLoadCredential=unselected:{}/./target-canary\nLoadCredential=omitted\nEnvironment=API_TOKEN=inline-canary\n", fixture.0.display())).unwrap();
    let at = "2026-03-01T00:00:00Z";
    let capture = [
        "synthetic-systemd-lineage",
        at,
        unit,
        other_unit,
        "--",
        target,
        other,
    ];
    let output = cli(&capture);
    assert!(output.status.success() && output.stderr.is_empty());
    assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
    let wire = output.stdout;
    let report: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(report["schema_version"], 2);
    assert_eq!(
        report["systemd"],
        json!([
            {"unmatched_absolute":1,"deferred":2},
            {"unmatched_absolute":1,"deferred":1}
        ])
    );
    assert_eq!(report["format"]["samples"][2], json!(["json_object", true]));
    assert_eq!(report["references"].as_array().unwrap().len(), 1);
    assert_eq!(report["references"][0]["workload"], 1);
    assert_eq!(report["references"][0]["occurrence"], 2);
    let graph = FormatLineage::decode(&wire).unwrap().graph().unwrap();
    assert!(graph.graph().observations.iter().any(|obs| {
        obs.rule_id == "synthetic.systemd-credential-path.v1" && obs.subject_id == "workload.1"
    }));
    assert!(graph.node("workload.2").is_none());
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/references/0/occurrence", json!(0)),
        ("/references/0/workload", json!(3)),
        ("/references/0/valid_from_ns", json!(0)),
        ("/systemd/0/deferred", json!(128)),
        ("/systemd", Value::Null),
        ("/format/samples/0", json!(["other_text", false])),
    ] {
        let mut tampered = report.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    assert!(!cli(&["synthetic-systemd-lineage", at, unit, "--", alias])
        .status
        .success());
    assert!(
        !cli(&["synthetic-systemd-lineage", at, target, "--", other])
            .status
            .success()
    );
    let missing = query(&["synthetic-systemd-lineage", at, unit, "--"]);
    assert_eq!(missing["references"], json!([]));
    assert_eq!(missing["systemd"][0]["unmatched_absolute"], 3);

    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{args:?}: {output:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
        output.stdout
    };
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    let db = db_path.to_str().unwrap();
    let keys = keys_path.to_str().unwrap();
    let domain = "domain.synthetic";
    let format = pipe(&["from-format-lineage", "snapshot"], &wire);
    pipe(
        &["put-format", db, keys, domain, "service-lineage"],
        &format,
    );
    pipe(
        &["put-format-lineage", db, keys, domain, "service-lineage"],
        &wire,
    );
    let stored = cli(&["get-format-lineage", db, keys, domain, "service-lineage"]);
    assert!(stored.status.success());
    assert_eq!(stored.stdout, wire);
    let coverage: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage", "systemd-coverage"],
        &stored.stdout,
    ))
    .unwrap();
    assert_eq!(coverage["result"]["services"], report["systemd"]);
    assert_eq!(coverage["result"]["matched_references"], 1);
    let impact: Value = serde_json::from_slice(&pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "credential-value-literal",
            "--as-of",
            at,
        ],
        &wire,
    ))
    .unwrap();
    assert_eq!(impact["result"]["workloads"].as_array().unwrap().len(), 1);
    assert_eq!(
        impact["result"]["workloads"][0]["references"][0]["to_id"],
        "sample.02"
    );

    fs::write(
        unit,
        format!("[Service]\nLoadCredential=selected:{other}\n"),
    )
    .unwrap();
    fs::write(
        other_unit,
        format!("[Service]\nLoadCredential=selected:{target}\n"),
    )
    .unwrap();
    let later = cli(&[
        "synthetic-systemd-lineage",
        "2026-03-02T00:00:00Z",
        other_unit,
        unit,
        "--",
        other,
        target,
    ]);
    assert!(later.status.success());
    let alignment = br#"{"services":[{"earlier":0,"later":1}],"targets":[{"earlier":2,"later":3},{"earlier":3,"later":2}]}"#;
    let mut paired = stored.stdout.clone();
    paired.extend_from_slice(&later.stdout);
    paired.extend_from_slice(alignment);
    let changes = pipe(&["compare-systemd-lineages", "changes"], &paired);
    let report: Value = serde_json::from_slice(&changes).unwrap();
    let rows = report["result"]["references"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["status"], "recorded_earlier_only");
    assert_eq!(
        rows[0]["later"],
        json!({"service":1,"target":3,"recorded":false})
    );
    assert_eq!(rows[1]["status"], "unpaired_later");
    assert_eq!(rows[1]["earlier"], Value::Null);
    assert_eq!(rows[2]["status"], "recorded_later_only");
    assert_eq!(
        rows[2]["earlier"],
        json!({"service":0,"target":3,"recorded":false})
    );
    let snapshot = pipe(&["compare-systemd-lineages", "snapshot"], &paired);
    assert_eq!(
        pipe(&["from-systemd-lineage-comparison", "changes"], &snapshot),
        changes
    );
    assert_eq!(
        pipe(&["from-systemd-lineage-comparison", "earlier"], &snapshot),
        stored.stdout
    );
    assert_eq!(
        pipe(&["from-systemd-lineage-comparison", "later"], &snapshot),
        later.stdout
    );
    let put_pair = [
        "put-systemd-lineage-comparison",
        db,
        keys,
        domain,
        "systemd-pair",
    ];
    for _ in 0..2 {
        assert_eq!(
            serde_json::from_slice::<Value>(&pipe(&put_pair, &snapshot)).unwrap(),
            json!({"stored":true})
        );
    }
    let reopened = cli(&[
        "get-systemd-lineage-comparison",
        db,
        keys,
        domain,
        "systemd-pair",
    ]);
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(reopened.stdout, snapshot);
    let list = query(&["list-systemd-lineage-comparisons", db, keys, domain]);
    assert_eq!(list["runs"][0]["run"], "systemd-pair");
    assert_eq!(list["runs"][0]["paired_services"], 1);
    assert_eq!(list["runs"][0]["paired_targets"], 2);
    let after = query(&[
        "list-systemd-lineage-comparisons",
        db,
        keys,
        domain,
        "systemd-pair",
    ]);
    assert_eq!(after["runs"], json!([]));
}

#[test]
fn systemd_name_matching_is_explicit_and_never_chooses_an_ambiguous_candidate() {
    use ds_domain::{
        formats::lineage::FormatLineage,
        graph::{Confidence, Method},
    };
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let first = fixture.0.join("scope-a");
    let second = fixture.0.join("scope-b");
    let db = fixture.0.join("catalog");
    for path in [&first, &second, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let unit = fixture.0.join("unit-canary");
    let candidates = [
        first.join("unique-canary"),
        first.join("remote-canary"),
        first.join("shared-canary"),
        second.join("shared-canary"),
        second.join("preferred-canary"),
    ];
    for candidate in &candidates {
        fs::write(candidate, br#"{"token":"value-canary"}"#).unwrap();
    }
    let targets = candidates.each_ref().map(|path| path.to_str().unwrap());
    fs::write(&unit, format!("[Service]\nLoadCredential=alias:unique-canary\nLoadCredentialEncrypted=remote-canary\nImportCredential=shared-canary:renamed\nImportCredential=unique-canary:renamed\nImportCredential=optional.*\nLoadCredential=direct:{}\nLoadCredential=weak:preferred-canary\nLoadCredential=strong:{}\nLoadCredential=missing-canary\n", targets[3], targets[4])).unwrap();
    let at = "2026-03-01T00:00:00Z";
    let mut args = vec![
        "synthetic-systemd-lineage",
        at,
        unit.to_str().unwrap(),
        "--",
    ];
    args.extend(targets);
    let default = query(&args);
    assert_eq!(default["schema_version"], 2);
    assert_eq!(default["references"].as_array().unwrap().len(), 2);
    assert_eq!(default["systemd"][0]["deferred"], 7);
    args.insert(2, "--match-credential-ids");
    args[1] = "2026-03-02T00:00:00Z";
    let output = cli(&args);
    assert!(output.status.success() && output.stderr.is_empty());
    let wire = output.stdout;
    assert!(!String::from_utf8_lossy(&wire).contains("canary"));
    let report: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(report["schema_version"], 3);
    assert_eq!(
        report["systemd"],
        json!([{"deferred":1,"unmatched_absolute":0}])
    );
    assert_eq!(
        report["systemd_names"],
        json!({
            "services":[{"unmatched":1,"ambiguous":1}],
            "bindings":[{"workload":1,"occurrence":1},{"workload":1,"occurrence":2}]
        })
    );
    let decoded = FormatLineage::decode(&wire).unwrap();
    let graph = decoded.graph().unwrap();
    let observed: Vec<_> = graph
        .graph()
        .relationships
        .iter()
        .map(|r| (r.to_id.as_str(), r.confidence))
        .collect();
    assert_eq!(
        observed,
        [
            ("sample.01", Confidence::Inferred),
            ("sample.02", Confidence::Inferred),
            ("sample.04", Confidence::Declared),
            ("sample.05", Confidence::Declared),
        ]
    );
    assert_eq!(
        graph
            .graph()
            .observations
            .iter()
            .filter(|o| o.method == Method::StaticReference
                && o.rule_id == "synthetic.systemd-credential-name.v1")
            .count(),
        2
    );
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/systemd_names/services", json!([])),
        ("/systemd_names/services/0/ambiguous", json!(128)),
        ("/systemd_names/bindings/0/occurrence", json!(3)),
        ("/systemd_names/bindings/0/occurrence", json!(2)),
        ("/systemd_names/bindings/0", json!([1, 1])),
    ] {
        let mut tampered = report.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let pipe = |args: &[&str], data: &[u8]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
        let mut child = command
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{args:?}: {output:?}"
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("canary"));
        output.stdout
    };
    let names: Value =
        serde_json::from_slice(&pipe(&["from-format-lineage", "systemd-coverage"], &wire)).unwrap();
    assert_eq!(names["result"]["names"], report["systemd_names"]);
    let impact: Value = serde_json::from_slice(&pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "json-object",
            "--as-of",
            args[1],
        ],
        &wire,
    ))
    .unwrap();
    let references = impact["result"]["workloads"][0]["references"]
        .as_array()
        .unwrap();
    assert_eq!(references.len(), 4);
    assert_eq!(references[0]["confidence"], "inferred");
    assert_eq!(references[3]["confidence"], "declared");

    let keys_path = fixture.keys();
    let domain = "domain.synthetic";
    let selection = [
        db.to_str().unwrap(),
        keys_path.to_str().unwrap(),
        domain,
        "named-capture",
    ];
    let base = pipe(&["from-format-lineage", "snapshot"], &wire);
    pipe(&[&["put-format"][..], &selection].concat(), &base);
    pipe(&[&["put-format-lineage"][..], &selection].concat(), &wire);
    let reopened = cli(&[&["get-format-lineage"][..], &selection].concat());
    assert!(reopened.status.success());
    assert_eq!(reopened.stdout, wire);

    let mut pair_input = serde_json::to_vec(&default).unwrap();
    pair_input.push(b'\n');
    pair_input.extend_from_slice(&wire);
    pair_input.extend_from_slice(br#"{"services":[{"earlier":0,"later":0}],"targets":[{"earlier":1,"later":1},{"earlier":2,"later":2},{"earlier":4,"later":4},{"earlier":5,"later":5}]}"#);
    let paired: Value =
        serde_json::from_slice(&pipe(&["compare-systemd-lineages", "changes"], &pair_input))
            .unwrap();
    assert_eq!(
        paired["result"]["later"]["name_coverage"],
        report["systemd_names"]["services"]
    );
    let changes = paired["result"]["references"].as_array().unwrap();
    assert_eq!(changes[2]["status"], "recorded_later_only");
    assert_eq!(
        changes[2]["later"],
        json!({"service":0,"target":1,"recorded":true,"matched_by_name":true})
    );
}

#[test]
fn systemd_environment_files_resolve_after_reset_with_independent_evidence() {
    use ds_domain::{formats::lineage::FormatLineage, graph::Confidence};
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let service = fixture.0.join("service-canary");
    let env_service = fixture.0.join("environment-service-canary");
    let reset = fixture.0.join("reset-canary");
    let optional = fixture.0.join("optional-canary");
    let shared = fixture.0.join("shared-canary");
    fs::write(&reset, br#"{"token":"value-canary"}"#).unwrap();
    fs::write(&optional, b"APP_PASSWORD=earlier-canary\n").unwrap();
    fs::write(&shared, b"APP_TOKEN='unterminated-canary\n").unwrap();
    let [service, env_service, reset, optional, shared] =
        [&service, &env_service, &reset, &optional, &shared].map(|path| path.to_str().unwrap());
    fs::write(
        service,
        format!(
            "[Service]\nLoadCredential=alias:shared-canary\n\
             EnvironmentFile={reset}\nEnvironmentFile=-%t/old-canary\nEnvironmentFile=\n\
             EnvironmentFile=-{optional}\nEnvironmentFile=-{shared}\nEnvironmentFile={shared}\n\
             EnvironmentFile=/fixture/missing-required-canary\n\
             EnvironmentFile=-/fixture/missing-optional-canary\n\
             EnvironmentFile=/fixture/glob-canary*\nEnvironmentFile=/%t/fixture-canary\n"
        ),
    )
    .unwrap();
    fs::write(
        env_service,
        format!("[Service]\nEnvironmentFile={optional}\n"),
    )
    .unwrap();
    let at = "2026-03-01T00:00:00Z";
    let args = ["synthetic-systemd-lineage", at, "--match-credential-ids"];
    let selection = [service, env_service, "--", reset, optional, shared];
    let previous = query(&[&args[..], &selection].concat());
    assert_eq!(previous["schema_version"], 3);
    assert_eq!(previous["references"].as_array().unwrap().len(), 1);
    let mut args = [&args[..], &["--include-environment-files"], &selection].concat();
    let earlier = query(&args);
    fs::write(
        optional,
        b"APP_PASSWORD=discarded-canary\nAPP_PASSWORD=''\nOTHER='line\nHIDDEN_TOKEN=ignored-canary\n'\n",
    )
    .unwrap();
    fs::write(shared, b"APP_TOKEN=\"multi-\nline-value-canary\"\n").unwrap();
    args[1] = "2026-03-02T00:00:00Z";
    let output = cli(&args);
    assert!(output.status.success() && output.stderr.is_empty());
    let wire = output.stdout;
    assert!(!String::from_utf8_lossy(&wire).contains("canary"));
    let report: Value = serde_json::from_slice(&wire).unwrap();
    assert_eq!(report["schema_version"], 4);
    assert_eq!(
        report["format"]["samples"],
        json!([
            ["systemd_service", true],
            ["systemd_service", false],
            ["json_object", true],
            ["systemd_environment_file", true],
            ["systemd_environment_file", true]
        ])
    );
    assert_eq!(
        report["format"]["credential_value_kinds"],
        json!([2, 0, 4, 1, 4])
    );
    assert_eq!(
        report["environment_files"],
        json!({
            "services":[
                {"unmatched_required":1,"unmatched_optional":1,"deferred":2},
                {"unmatched_required":0,"unmatched_optional":0,"deferred":0}
            ],
            "bindings":[
                {"workload":1,"occurrence":3,"requirement":"optional","environment_only":true},
                {"workload":1,"occurrence":4,"requirement":"required","environment_only":false},
                {"workload":2,"occurrence":3,"requirement":"required","environment_only":true}
            ]
        })
    );
    let graph = FormatLineage::decode(&wire).unwrap().graph().unwrap();
    let links = &graph.graph().relationships;
    assert_eq!(links.len(), 3);
    assert!(links
        .iter()
        .all(|link| link.confidence == Confidence::Declared));
    let shared = links.iter().find(|link| link.to_id == "sample.04").unwrap();
    let rules: Vec<_> = shared
        .observation_ids
        .iter()
        .map(|id| {
            graph
                .graph()
                .observations
                .iter()
                .find(|observation| observation.id == *id)
                .unwrap()
                .rule_id
                .as_str()
        })
        .collect();
    assert!(rules.contains(&"synthetic.systemd-required-environment-file.v1"));
    assert!(rules.contains(&"synthetic.systemd-credential-name.v1"));

    for (field, invalid) in [
        ("/environment_files/services", json!([])),
        ("/environment_files/services/0/deferred", json!(128)),
        ("/environment_files/bindings/0/occurrence", json!(2)),
        ("/environment_files/bindings/0/occurrence", json!(4)),
        (
            "/environment_files/bindings/0",
            json!([1, 3, "optional", true]),
        ),
        (
            "/environment_files/bindings/1/environment_only",
            json!(true),
        ),
        ("/environment_files/bindings/0/requirement", json!("canary")),
        ("/environment_files", Value::Null),
        ("/schema_version", json!(3)),
        ("/format/rule_version", json!(19)),
        ("/format/samples/2/0", json!("systemd_environment_file")),
        ("/format/credential_value_kinds/3", json!(2)),
    ] {
        let mut tampered = report.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let compose = |earlier: &Value| {
        let mut pair_input = serde_json::to_vec(earlier).unwrap();
        pair_input.push(b'\n');
        pair_input.extend_from_slice(&wire);
        pair_input.extend_from_slice(br#"{"services":[{"earlier":0,"later":0},{"earlier":1,"later":1}],"targets":[{"earlier":2,"later":2},{"earlier":3,"later":3},{"earlier":4,"later":4}]}"#);
        pipe(&["compare-systemd-lineages", "snapshot"], &pair_input)
    };
    let legacy_pair = compose(&previous);
    let comparison: Value = serde_json::from_slice(&pipe(
        &["from-systemd-lineage-comparison", "changes"],
        &legacy_pair,
    ))
    .unwrap();
    let retained = &comparison["result"]["references"][0];
    assert_eq!(retained["status"], "recorded_at_both");
    assert_eq!(retained["earlier"]["environment_file"], Value::Null);
    assert_eq!(retained["later"]["environment_file"], "required");
    assert_eq!(retained["later"]["matched_by_name"], true);

    let pair = compose(&earlier);
    let db = fixture.0.join("catalog");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = fixture.keys();
    let catalog = [
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
        "env-files",
    ];
    let base = pipe(&["from-format-lineage", "snapshot"], &wire);
    pipe(&[&["put-format"][..], &catalog].concat(), &base);
    pipe(&[&["put-format-lineage"][..], &catalog].concat(), &wire);
    pipe(
        &[&["put-systemd-lineage-comparison"][..], &catalog].concat(),
        &pair,
    );
    let reopened = pipe(&[&["get-format-lineage"][..], &catalog].concat(), b"");
    assert_eq!(reopened, wire);
    let impact: Value = serde_json::from_slice(&pipe(
        &[
            "from-format-lineage",
            "impact-evidence",
            "credential-value-empty",
            "--as-of",
            args[1],
        ],
        &reopened,
    ))
    .unwrap();
    assert_eq!(impact["result"]["matched_samples"][0]["id"], "sample.03");
    assert_eq!(
        impact["result"]["matched_samples"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(impact["result"]["workloads"].as_array().unwrap().len(), 2);
    assert_eq!(
        impact["result"]["workloads"][0]["references"][0]["to_id"],
        "sample.03"
    );
    let reopened_pair = pipe(
        &[&["get-systemd-lineage-comparison"][..], &catalog].concat(),
        b"",
    );
    assert_eq!(reopened_pair, pair);
    let comparison = pipe(
        &["from-systemd-lineage-comparison", "changes"],
        &reopened_pair,
    );
    assert!(!String::from_utf8_lossy(&comparison).contains("canary"));
    let comparison: Value = serde_json::from_slice(&comparison).unwrap();
    let references = comparison["result"]["references"].as_array().unwrap();
    assert_eq!(references.len(), 3);
    assert!(references
        .iter()
        .all(|row| row["status"] == "recorded_at_both"));
    let targets = comparison["result"]["target_evidence"].as_array().unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0]["earlier"]["position"], 3);
    assert_eq!(targets[0]["later"]["position"], 3);
    assert_eq!(
        targets[0]["credential_evidence_changes"],
        json!([
            {
                "label":"credential-value-literal",
                "earlier":{"status":"observed"},
                "later":{"status":"no_match"}
            },
            {
                "label":"credential-value-empty",
                "earlier":{"status":"no_match"},
                "later":{"status":"observed"}
            }
        ])
    );
    assert_eq!(targets[1]["earlier"]["position"], 4);
    assert_eq!(
        targets[1]["credential_evidence_changes"][1],
        json!({
            "label":"credential-value-literal",
            "earlier":{"status":"unassessed","reason":"malformed"},
            "later":{"status":"observed"}
        })
    );
}

#[test]
fn sealed_gradle_properties_replay_without_exposing_values_or_names() {
    use ds_domain::formats::FormatSnapshot;
    use std::{io::Write, process::Stdio};

    let fixture = Fixture::new();
    let file = fixture.0.join("CANARY-extensionless-gradle");
    fs::write(
        &file,
        include_bytes!("../../../fixtures/gradle-properties-v1"),
    )
    .unwrap();
    let report = cli(&[
        "synthetic-format-file",
        file.to_str().unwrap(),
        "--snapshot",
        "2026-03-01T00:00:00Z",
    ]);
    assert!(report.status.success() && report.stderr.is_empty());
    let snapshot = FormatSnapshot::decode(&report.stdout).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        [
            "gradle-properties",
            "potential-credential-field",
            "credential-value-empty",
            "credential-value-reference",
            "credential-value-literal",
            "credential-value-unclassified",
        ]
    );
    let mut viewer = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["from-format-snapshot", "find-evidence", "gradle-properties"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    viewer
        .stdin
        .take()
        .unwrap()
        .write_all(&report.stdout)
        .unwrap();
    let page = viewer.wait_with_output().unwrap();
    assert!(page.status.success() && page.stderr.is_empty());
    let result: serde_json::Value = serde_json::from_slice(&page.stdout).unwrap();
    let view = &result["result"];
    assert_eq!(view["page"]["items"][0]["id"], "sample.00");
    assert!(view["observations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|observation| {
            observation["rule_id"]
                == format!(
                    "format.v{}.gradle-properties",
                    ds_domain::formats::RULE_VERSION
                )
        }));
    for output in [report.stdout, page.stdout] {
        let text = std::str::from_utf8(&output).unwrap();
        for marker in ["CANARY", "FIXTURE_TOKEN", "repoPassword", "path_hex"] {
            assert!(!text.contains(marker));
        }
    }
}

#[test]
fn sealed_cargo_credentials_replay_from_an_extensionless_file() {
    use ds_domain::formats::FormatSnapshot;
    use std::{io::Write, process::Stdio};

    let fixture = Fixture::new();
    let file = fixture.0.join("CARGO_PATH_CANARY");
    fs::write(
        &file,
        include_bytes!("../../../fixtures/cargo-registry-credentials-v1"),
    )
    .unwrap();
    let exported = cli(&[
        "synthetic-format-file",
        file.to_str().unwrap(),
        "--snapshot",
        "2026-03-01T00:00:00Z",
    ]);
    assert!(exported.status.success() && exported.stderr.is_empty());
    let snapshot = FormatSnapshot::decode(&exported.stdout).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        [
            "cargo-registry-credentials",
            "potential-credential-field",
            "credential-value-empty",
            "credential-value-literal",
        ]
    );
    let mut viewer = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args([
            "from-format-snapshot",
            "find-evidence",
            "cargo-registry-credentials",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    viewer
        .stdin
        .take()
        .unwrap()
        .write_all(&exported.stdout)
        .unwrap();
    let replay = viewer.wait_with_output().unwrap();
    assert!(replay.status.success() && replay.stderr.is_empty());
    let page: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(page["result"]["page"]["items"][0]["id"], "sample.00");
    assert!(page["result"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["rule_id"]
                == format!(
                    "format.v{}.cargo-registry-credentials",
                    ds_domain::formats::RULE_VERSION
                )
        }));
    for output in [exported.stdout, replay.stdout] {
        let output = std::str::from_utf8(&output).unwrap();
        for marker in [
            "CANARY",
            "fixture_cargo_alias",
            "CARGO_PLACEHOLDER",
            "path_hex",
        ] {
            assert!(!output.contains(marker));
        }
    }
}

#[test]
fn sealed_htpasswd_verifiers_replay_without_account_names_or_hashes() {
    use ds_domain::formats::FormatSnapshot;
    use std::{io::Write, process::Stdio};

    let fixture = Fixture::new();
    let file = fixture.0.join("VERIFIER_PATH_CANARY");
    let source = include_str!("../../../fixtures/htpasswd-verifiers-v1");
    fs::write(&file, source).unwrap();
    let exported = cli(&[
        "synthetic-format-file",
        file.to_str().unwrap(),
        "--snapshot",
        "2026-03-01T00:00:00Z",
    ]);
    assert!(exported.status.success() && exported.stderr.is_empty());
    let snapshot = FormatSnapshot::decode(&exported.stdout).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        [
            "htpasswd",
            "potential-credential-field",
            "credential-value-unclassified",
        ]
    );
    let mut reader = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["from-format-snapshot", "find-evidence", "htpasswd"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    reader
        .stdin
        .take()
        .unwrap()
        .write_all(&exported.stdout)
        .unwrap();
    let output = reader.wait_with_output().unwrap();
    assert!(output.status.success() && output.stderr.is_empty());
    let page: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(page["result"]["page"]["items"][0]["id"], "sample.00");
    assert!(page["result"]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["rule_id"] == format!("format.v{}.htpasswd", ds_domain::formats::RULE_VERSION)
        }));
    for stdout in [&exported.stdout, &output.stdout] {
        let text = std::str::from_utf8(stdout).unwrap();
        assert!(!text.contains("VERIFIER_PATH_CANARY"));
        assert!(!text.contains("path_hex"));
        for (user, verifier) in source.lines().filter_map(|line| line.split_once(':')) {
            assert!(!text.contains(user) && !text.contains(verifier));
        }
    }
}

#[test]
fn format_snapshot_can_require_two_evidence_labels() {
    use ds_domain::formats::{CredentialValueKind, Format, FormatSnapshot};
    use serde_json::Value;
    use std::{io::Write, process::Stdio};

    let snapshot = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (
                Format::CargoRegistryCredentials,
                CredentialValueKind::Literal.into(),
            ),
            (
                Format::CargoRegistryCredentials,
                CredentialValueKind::Empty.into(),
            ),
            (Format::JsonObject, CredentialValueKind::Literal.into()),
        ],
        None,
    )
    .unwrap()
    .encode()
    .unwrap();
    let run = |labels: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["from-format-snapshot", "find-evidence"])
            .args(labels)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&snapshot).unwrap();
        child.wait_with_output().unwrap()
    };
    let cargo = "cargo-registry-credentials";
    let literal = "credential-value-literal";
    for (labels, expected) in [
        (&[cargo][..], &["sample.00", "sample.01"][..]),
        (&[cargo, literal], &["sample.00"]),
        (&[literal, cargo], &["sample.00"]),
        (&[cargo, "credential-value-empty"], &["sample.01"]),
    ] {
        let output = run(labels);
        assert!(output.status.success() && output.stderr.is_empty());
        let page: Value = serde_json::from_slice(&output.stdout).unwrap();
        let found = page["result"]["page"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["id"].as_str().unwrap());
        assert!(found.eq(expected.iter().copied()));
        assert_eq!(page["result"]["page"]["absence_is_not_proof"], true);
    }
    for labels in [
        &[cargo, cargo][..],
        &[cargo, "unrecognized-evidence"],
        &[cargo, literal, "credential-value-empty"],
    ] {
        let output = run(labels);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn sealed_format_detector_recognizes_pkcs12_without_a_filename_hint() {
    use ds_domain::formats::{Format, FormatSnapshot};
    use serde_json::json;

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let file = fixture.0.join("extensionless");
    let sample = include_bytes!("../../../fixtures/synthetic-pkcs12-der-v1.bin");
    fs::write(&file, sample).unwrap();
    let file = file.to_str().unwrap();
    let value = query(&["synthetic-format-file", file, "--snapshot", AT]);
    assert_eq!(value["samples"], json!([["pkcs12_der", false]]));
    assert!(!value.to_string().contains("extensionless"));
    assert!(!value.to_string().contains("SYNTHETIC-PFX-CANARY"));
    let snapshot = FormatSnapshot::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
    let evidence = snapshot.sample_evidence(0).unwrap();
    assert_eq!(evidence.observations, [Format::Pkcs12Der.label()]);
    assert!(!evidence.prefix_only);

    let mut prefix = sample.to_vec();
    prefix.resize(8193, 0);
    fs::write(file, prefix).unwrap();
    let value = query(&[
        "synthetic-format-tree",
        AT,
        "--with-headers",
        "--",
        fixture.0.to_str().unwrap(),
    ]);
    assert_eq!(value["samples"], json!([["unrecognized_header", false]]));
}

#[test]
fn sealed_jks_classification_replays_the_recorded_extensionless_occurrence() {
    use ds_domain::formats::FormatSnapshot;
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;

    let fixture = Fixture::new();
    let root = fixture.0.join("source");
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    for path in [&root, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let file = root.join("CANARY-extensionless");
    let jks = include_bytes!("../../../fixtures/synthetic-jks-trust-v1.bin");
    fs::write(&file, jks).unwrap();
    let [root, db, keys, file] = [&root, &db, &keys, &file].map(|path| path.to_str().unwrap());
    let observed = "2099-06-01T00:00:00Z";
    let effective = "2099-06-02T00:00:00Z";
    let redacted = |args: &[&str]| {
        let value = query(args);
        let text = value.to_string().to_ascii_lowercase();
        assert!(!text.contains("canary") && !text.contains("path_hex"));
        value
    };
    let result = redacted(&["synthetic-format-file", file, "--snapshot", observed]);
    assert_eq!(result["samples"], json!([["jks_keystore", false]]));
    let snapshot = FormatSnapshot::decode(&serde_json::to_vec(&result).unwrap()).unwrap();
    let evidence = snapshot.sample_evidence(0).unwrap();
    assert_eq!(evidence.observations, ["jks-keystore"]);
    assert!(!evidence.prefix_only);

    let domain = "domain.synthetic";
    assert_eq!(
        redacted(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            "capture",
            "--",
            root,
        ])["unprofiled_candidates"],
        1
    );
    redacted(&[
        "assign",
        db,
        keys,
        domain,
        "capture",
        "occ.00000",
        "1",
        "0",
        "7",
        "1",
        effective,
    ]);
    let verified = redacted(&[
        "observe-identity-format",
        db,
        keys,
        domain,
        "1",
        "0",
        observed,
        effective,
        "jks-report",
        file,
    ]);
    assert_eq!(verified["verified_file_version"], true);
    assert_eq!(
        redacted(&["get-format", db, keys, domain, "jks-report"]),
        result
    );

    let mut oversized = jks.to_vec();
    oversized.resize(8193, 0);
    fs::write(file, oversized).unwrap();
    let prefix = redacted(&[
        "synthetic-format-tree",
        observed,
        "--with-headers",
        "--",
        root,
    ]);
    assert_eq!(prefix["samples"], json!([["unrecognized_header", false]]));
    let identity = redacted(&[
        "identity-view",
        db,
        keys,
        domain,
        "7",
        effective,
        "--with-format-evidence",
        "find-evidence",
        "jks-keystore",
    ]);
    assert_eq!(
        identity["result"]["declarations"]["occ.1.00000"]["source_verification"],
        "recorded_file_version"
    );
}

#[test]
fn sealed_directory_prefixes_keep_header_and_complete_file_evidence_distinct() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::PermissionsExt, process::Stdio};

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let tree = fixture.0.join("SYNTHETIC-TREE-CANARY");
    fs::create_dir(&tree).unwrap();
    let container = tree.join("a.jpg");
    fs::write(&container, b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&container)
        .unwrap()
        .set_len(64 * 1024 * 1024)
        .unwrap();
    let mut armor = b"-----BEGIN CERTIFICATE-----\r\n".to_vec();
    armor.resize(8193, 0xff);
    fs::write(tree.join("b"), armor).unwrap();
    let mut text = br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#.to_vec();
    text.resize(8192, b' ');
    fs::write(tree.join("d"), &text).unwrap();
    text.push(b'!');
    fs::write(tree.join("c"), text).unwrap();
    let tree_path = tree.to_str().unwrap();

    let clean = |out: std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY"));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let complete = clean(cli(&["synthetic-format-tree", AT, "--", tree_path]));
    assert_eq!(complete["samples"], json!([["json_object", true]]));
    assert_eq!(complete["tree_coverage"]["skipped_oversized"], 3);

    let args = [
        "synthetic-format-tree",
        AT,
        "--with-headers",
        "--with-profiles",
        "--",
        tree_path,
    ];
    let sampled = cli(&args);
    let value = clean(sampled.clone());
    assert_eq!(value["schema_version"], 4);
    assert_eq!(value["rule_version"], ds_domain::formats::RULE_VERSION);
    assert_eq!(value["prefix_mask"], "0000000000000007");
    assert_eq!(
        value["samples"],
        json!([
            ["kdbx_header", false],
            ["certificate_armor", false],
            ["unrecognized_header", false],
            ["json_object", true]
        ])
    );
    assert_eq!(value["credential_value_kinds"], "0004");
    assert_eq!(
        value["tree_coverage"],
        json!({
            "entries_visited":4, "files_classified":4, "skipped_oversized":0, "skipped_sample_limit":0
        })
    );
    let mut reader = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["from-format-snapshot", "overview"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    reader
        .stdin
        .take()
        .unwrap()
        .write_all(&sampled.stdout)
        .unwrap();
    let overview = clean(reader.wait_with_output().unwrap());
    let formats = &overview["result"]["synthetic_format_observations"];
    assert_eq!(formats["prefix_samples"], 3);
    assert_eq!(formats["field_hint_observations"], 1);
    assert_eq!(formats["by_format"]["kdbx-header"], 1);
    assert_eq!(formats["by_format"]["unrecognized-header"], 1);
    assert_eq!(overview["result"]["incomplete_source_coverage"], true);

    for index in 0..60 {
        fs::write(tree.join(format!("extra-{index:02}")), []).unwrap();
    }
    let skipped = tree.join("z-unread");
    fs::write(&skipped, [b'x'; 8193]).unwrap();
    fs::set_permissions(&skipped, fs::Permissions::from_mode(0o000)).unwrap();
    let capped = clean(cli(&args));
    assert_eq!(
        capped["tree_coverage"],
        json!({
            "entries_visited":65, "files_classified":64, "skipped_oversized":0, "skipped_sample_limit":1
        })
    );
    assert_eq!(capped["prefix_mask"], "0000000000000007");

    fs::set_permissions(&container, fs::Permissions::from_mode(0o000)).unwrap();
    for out in [
        cli(&args),
        cli(&[
            "synthetic-format-files",
            AT,
            "--with-headers",
            "--",
            tree_path,
        ]),
    ] {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn sealed_format_tree_pages_eligible_files_and_preserves_partial_coverage() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::PermissionsExt, process::Stdio};

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let tree = fixture.0.join("tree-window-canary");
    let nested = tree.join("sub-canary");
    fs::create_dir_all(&nested).unwrap();
    for index in 0..130 {
        fs::write(tree.join(format!("{index:03}")), []).unwrap();
    }
    let first_in_second = tree.join("064");
    fs::write(&first_in_second, br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#).unwrap();
    fs::write(
        nested.join("extensionless"),
        b"PASSWORD=${SYNTHETIC_REFERENCE}\n",
    )
    .unwrap();
    let mut header = b"-----BEGIN CERTIFICATE-----\n".to_vec();
    header.resize(8193, b' ');
    fs::write(tree.join(".oversized-canary"), header).unwrap();
    let path = tree.to_str().unwrap();
    let invoke = |offset: &str, headers: bool| {
        let mut args = vec![
            "synthetic-format-tree",
            AT,
            "--with-profiles",
            "--after-sample",
            offset,
        ];
        if headers {
            args.push("--with-headers");
        }
        args.extend(["--", path]);
        cli(&args)
    };
    let decode = |out: &std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.to_ascii_lowercase().contains("canary"));
        assert!(!text.contains("SYNTHETIC_REFERENCE"));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let first = decode(&invoke("0", false));
    assert_eq!(first["schema_version"], 5);
    assert_eq!(
        first["tree_window"],
        json!({"after_sample":0,"next_after":64})
    );
    assert_eq!(
        first["tree_coverage"],
        json!({
            "entries_visited":133,"files_classified":64,"skipped_oversized":1,"skipped_sample_limit":67
        })
    );
    assert_eq!(first["samples"], json!(vec!["other_text"; 64]));
    let denied_before = tree.join("000");
    fs::set_permissions(&denied_before, fs::Permissions::from_mode(0o000)).unwrap();

    let output = invoke("64", false);
    let second = decode(&output);
    assert_eq!(
        second["tree_window"],
        json!({"after_sample":64,"next_after":128})
    );
    assert_eq!(second["samples"][0], "json_object");
    assert_eq!(
        second["credential_value_kinds"]
            .as_str()
            .unwrap()
            .as_bytes()[0],
        b'4'
    );
    assert_eq!(second["filename"]["profiles"][0], Value::Null);
    assert_eq!(second["tree_coverage"]["skipped_sample_limit"], 3);
    let mut overview = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["from-format-snapshot", "overview"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    overview
        .stdin
        .take()
        .unwrap()
        .write_all(&output.stdout)
        .unwrap();
    let reply = decode(&overview.wait_with_output().unwrap());
    assert_eq!(reply["result"]["tree_window"], second["tree_window"]);
    assert_eq!(reply["result"]["incomplete_source_coverage"], true);

    let last = decode(&invoke("128", false));
    assert_eq!(
        last["tree_window"],
        json!({"after_sample":128,"next_after":null})
    );
    assert_eq!(last["tree_coverage"]["files_classified"], 3);
    assert_eq!(last["credential_value_kinds"], "002");
    assert_eq!(decode(&invoke("131", false))["samples"], json!([]));
    let headers = decode(&invoke("64", true));
    assert_eq!(headers["samples"][0], "other_text");
    assert_eq!(headers["samples"][1], "json_object");
    assert_eq!(headers["tree_coverage"]["skipped_oversized"], 0);

    fs::set_permissions(&first_in_second, fs::Permissions::from_mode(0o000)).unwrap();
    for out in [
        invoke("64", false),
        invoke("132", false),
        invoke("065", false),
        invoke("257", false),
        cli(&[
            "synthetic-format-tree",
            AT,
            "--after-sample",
            "0",
            "--after-sample",
            "0",
            "--",
            path,
        ]),
        cli(&[
            "synthetic-format-files",
            AT,
            "--after-sample",
            "0",
            "--",
            path,
        ]),
    ] {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn sealed_format_tree_counts_unsupported_entries_across_pages() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::symlink, process::Stdio};

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let tree = fixture.0.join("tree");
    let outside = fixture.0.join("outside-canary");
    fs::create_dir(&tree).unwrap();
    fs::write(&outside, br#"{"token":"OUTSIDE-CONTENT-CANARY"}"#).unwrap();
    symlink(&outside, tree.join("000-symlink-canary")).unwrap();
    fs::hard_link(&outside, tree.join("010-hard-link-canary")).unwrap();
    let fifo = std::ffi::CString::new(tree.join("050-fifo-canary").as_os_str().as_encoded_bytes())
        .unwrap();
    // SAFETY: the C string points to a new entry in the private fixture.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    for index in 0..65 {
        fs::write(tree.join(format!("{index:03}")), b"synthetic text").unwrap();
    }
    fs::write(tree.join("064"), br#"{"synthetic":true}"#).unwrap();
    let path = tree.to_str().unwrap();
    let invoke = |offset| {
        cli(&[
            "synthetic-format-tree",
            AT,
            "--skip-unsupported",
            "--after-sample",
            offset,
            "--",
            path,
        ])
    };
    let decode = |out: &std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let report = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!report.to_ascii_lowercase().contains("canary"));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let skips = json!({"symlinks":1,"special":1,"hard_links":1});
    let first = decode(&invoke("0"));
    assert_eq!(first["schema_version"], 7);
    assert_eq!(first["samples"], json!(vec!["other_text"; 64]));
    assert_eq!(first["tree_skips"], skips);
    assert_eq!(
        first["tree_coverage"],
        json!({"entries_visited":68,"files_classified":64,"skipped_oversized":0,"skipped_sample_limit":1})
    );
    assert_eq!(
        first["tree_window"],
        json!({"after_sample":0,"next_after":64})
    );

    let output = invoke("64");
    let second = decode(&output);
    assert_eq!(second["samples"], json!(["json_object"]));
    assert_eq!(second["tree_skips"], skips);
    assert_eq!(
        second["tree_window"],
        json!({"after_sample":64,"next_after":null})
    );
    let mut overview = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["from-format-snapshot", "overview"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    overview
        .stdin
        .take()
        .unwrap()
        .write_all(&output.stdout)
        .unwrap();
    let overview = decode(&overview.wait_with_output().unwrap());
    assert_eq!(overview["result"]["tree_skips"], skips);
    assert_eq!(overview["result"]["incomplete_source_coverage"], true);
    let end = decode(&invoke("65"));
    assert_eq!(end["samples"], json!([]));
    assert_eq!(end["tree_skips"], skips);

    for out in [
        invoke("66"),
        cli(&["synthetic-format-tree", AT, "--", path]),
        cli(&[
            "synthetic-format-files",
            AT,
            "--skip-unsupported",
            "--",
            path,
        ]),
    ] {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn sealed_format_tree_pages_a_wide_tree_only_with_an_explicit_budget() {
    use serde_json::{json, Value};

    const AT: &str = "2026-03-01T00:00:00Z";
    let fixture = Fixture::new();
    let tree = fixture.0.join("wide-tree-canary");
    fs::create_dir(&tree).unwrap();
    for index in 0..1024 {
        fs::write(tree.join(format!("{index:04}")), b"synthetic text").unwrap();
    }
    fs::write(tree.join("1023"), br#"{"token":"WIDE-CONTENT-CANARY"}"#).unwrap();
    let path = tree.to_str().unwrap();
    let invoke = |budget, offset| {
        cli(&[
            "synthetic-format-tree",
            AT,
            "--max-entries",
            budget,
            "--after-sample",
            offset,
            "--",
            path,
        ])
    };
    let refused = |out: std::process::Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    };
    let decode = |out: std::process::Output| {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let report = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!report.to_ascii_lowercase().contains("canary"));
        let snapshot = ds_domain::formats::FormatSnapshot::decode(&out.stdout).unwrap();
        assert!(snapshot.graph().unwrap().has_incomplete_coverage());
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };

    refused(cli(&["synthetic-format-tree", AT, "--", path]));
    refused(invoke("1023", "0"));
    refused(invoke("1025", "0"));
    refused(invoke("01024", "0"));
    refused(invoke("0", "0"));
    refused(invoke("1024", "1025"));

    let first = decode(invoke("1024", "0"));
    assert_eq!(first["schema_version"], 8);
    assert_eq!(first["tree_coverage"]["entries_visited"], 1024);
    assert_eq!(first["tree_coverage"]["files_classified"], 64);
    assert_eq!(first["tree_coverage"]["skipped_sample_limit"], 960);
    assert_eq!(
        first["tree_window"],
        json!({"after_sample":0,"next_after":64})
    );
    assert_eq!(first["samples"], json!(vec!["other_text"; 64]));
    let last = decode(invoke("1024", "960"));
    assert_eq!(
        last["tree_window"],
        json!({"after_sample":960,"next_after":null})
    );
    assert_eq!(last["tree_coverage"]["skipped_sample_limit"], 0);
    assert_eq!(last["samples"][63], "json_object");
    assert_eq!(
        last["credential_value_kinds"].as_str().unwrap().as_bytes()[63],
        b'4'
    );
    let end = decode(invoke("1024", "1024"));
    assert_eq!(end["samples"], json!([]));
    assert_eq!(end["tree_coverage"]["files_classified"], 0);
    assert_eq!(
        end["tree_window"],
        json!({"after_sample":1024,"next_after":null})
    );

    fs::write(tree.join("1024"), b"one too many").unwrap();
    refused(invoke("1024", "0"));
}

#[test]
fn format_coverage_reopens_from_the_encrypted_catalog_and_copy() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let f = Fixture::new();
    let keys = f.keys();
    let db = f.0.join("catalog");
    let restored = f.0.join("restored");
    let new_keys = f.0.join("restore-keys");
    let source = f.0.join("tree");
    for path in [&db, &restored, &new_keys, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let file = source.join("SYNTHETIC-NAME-CANARY");
    fs::write(&file, br#"{"token":"SYNTHETIC-CONTENT-CANARY"}"#).unwrap();
    fs::write(source.join("oversized"), [b'x'; 8193]).unwrap();
    let domain = "domain.synthetic";
    let run = "91";
    let snapshot = cli(&[
        "synthetic-format-tree",
        "2026-03-01T00:00:00Z",
        "--",
        source.to_str().unwrap(),
    ]);
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());

    let db = db.to_str().unwrap();
    let keys = keys.to_str().unwrap();
    let invoke = |args: &[&str], bytes: &[u8]| {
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
    };
    let refused = |out: std::process::Output| {
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    };
    let put = ["put-format", db, keys, domain, run];
    let get = ["get-format", db, keys, domain, run];
    let mut invalid: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    invalid["path"] = "SYNTHETIC-NAME-CANARY".into();
    refused(invoke(&put, &serde_json::to_vec(&invalid).unwrap()));
    refused(invoke(&put, &[b' '; 4097]));
    let saved_wire = f.0.join("wire-fixture");
    fs::write(&saved_wire, &snapshot.stdout).unwrap();
    refused(
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(put)
            .stdin(fs::File::open(saved_wire).unwrap())
            .output()
            .unwrap(),
    );
    assert!(fs::read_dir(db).unwrap().next().is_none());

    for _ in 0..2 {
        let stored = invoke(&put, &snapshot.stdout);
        assert!(stored.status.success() && stored.stderr.is_empty());
        assert_eq!(stored.stdout, b"{\"stored\":true}\n");
    }
    invalid.as_object_mut().unwrap().remove("path");
    invalid["observed_at"] = "2026-03-02T00:00:00Z".into();
    refused(invoke(&put, &serde_json::to_vec(&invalid).unwrap()));
    refused(cli(&["get-format", db, keys, "domain.other", run]));
    let get_result = cli(&get);
    assert!(get_result.status.success() && get_result.stderr.is_empty());
    assert_eq!(get_result.stdout, snapshot.stdout);
    let listing = cli(&["list-formats", db, keys, domain]);
    assert!(listing.status.success() && listing.stderr.is_empty());
    let page: serde_json::Value = serde_json::from_slice(&listing.stdout).unwrap();
    assert_eq!(
        page,
        serde_json::json!({"schema_version":1,"runs":[{
        "run":run, "observed_at":"2026-03-01T00:00:00Z", "snapshot_version":2,
        "rule_version":ds_domain::formats::RULE_VERSION, "samples":1, "field_hints":1,
        "tree_coverage":{"entries_visited":2,"files_classified":1,"skipped_oversized":1,"skipped_sample_limit":0}
    }], "next_after":null})
    );
    let tail = cli(&["list-formats", db, keys, domain, run]);
    assert!(tail.status.success());
    let page: serde_json::Value = serde_json::from_slice(&tail.stdout).unwrap();
    assert!(page["runs"].as_array().unwrap().is_empty() && page["next_after"].is_null());
    refused(cli(&["list-formats", db, keys, domain, "../"]));
    refused(cli(&["list-formats", db, keys, domain, run, "extra"]));
    refused(cli(&["list-formats", db, keys, "domain.other"]));
    let overview = invoke(&["from-format-snapshot", "overview"], &get_result.stdout);
    assert!(overview.status.success(), "{:?}", overview.stderr);
    let overview: serde_json::Value = serde_json::from_slice(&overview.stdout).unwrap();
    assert_eq!(overview["result"]["tree_coverage"]["files_classified"], 1);
    assert_eq!(overview["result"]["tree_coverage"]["skipped_oversized"], 1);
    let history = cli(&["history", db, keys, domain]);
    assert!(history.status.success());
    let history: serde_json::Value = serde_json::from_slice(&history.stdout).unwrap();
    assert!(history["runs"].as_array().unwrap().is_empty());

    let catalog_bytes = fs::read(Path::new(db).join("catalog.sqlite")).unwrap();
    assert!(!catalog_bytes.starts_with(b"SQLite format 3\0"));
    let restored = restored.to_str().unwrap();
    let new_keys = new_keys.to_str().unwrap();
    assert!(cli(&["init-key", new_keys]).status.success());
    assert!(cli(&["copy", db, keys, domain, restored, new_keys])
        .status
        .success());
    assert!(cli(&["verify", restored, new_keys, domain])
        .status
        .success());
    let reopened = cli(&["get-format", restored, new_keys, domain, run]);
    assert!(reopened.status.success());
    assert_eq!(reopened.stdout, snapshot.stdout);
    assert_eq!(
        fs::read(Path::new(db).join("catalog.sqlite")).unwrap(),
        catalog_bytes
    );
}

#[test]
fn sealed_vault_snapshot_preserves_declared_evidence_and_rejects_raw_exports() {
    use std::{io::Write, process::Stdio};

    let pipe = |query: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .arg("synthetic-vault")
            .args(query)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // An oversized envelope may cause the worker to close the pipe early.
        if let Err(error) = child.stdin.take().unwrap().write_all(data) {
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        }
        child.wait_with_output().unwrap()
    };
    let bytes = include_bytes!("../../../fixtures/vault-snapshot-v1.json");
    let envelope: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let metadata = pipe(&["metadata"], bytes);
    assert!(metadata.status.success(), "{:?}", metadata.stderr);
    let metadata: serde_json::Value = serde_json::from_slice(&metadata.stdout).unwrap();
    assert_eq!(metadata["synthetic"], true);
    assert_eq!(metadata["result"]["leases"], envelope["leases"]);
    assert_eq!(metadata["result"]["audit"], envelope["audit"]);

    let lineage = pipe(&["lineage", "version.1.2"], bytes);
    assert!(lineage.status.success(), "{:?}", lineage.stderr);
    let lineage: serde_json::Value = serde_json::from_slice(&lineage.stdout).unwrap();
    let result = &lineage["result"];
    assert_eq!(result["incomplete_source_coverage"], true);
    assert!(result["reached"]
        .as_array()
        .unwrap()
        .iter()
        .any(|node| { node["id"] == "workload.1" && node["confirmed_path_found"] == false }));
    let assertions: Vec<_> = result["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|edge| edge["relationship_id"].as_str())
        .collect();
    assert_eq!(assertions, ["reference.1.1.2", "rotation.1.2"]);

    let mut secret = envelope.clone();
    secret["items"][0]["versions"][1]["value"] = "SYNTHETIC-CANARY".into();
    let mut positional = envelope.clone();
    positional["items"][0]["versions"][0] =
        serde_json::json!([1, "2026-01-01T00:00:00Z", null, null]);
    let mut dangling = envelope.clone();
    dangling["references"][0]["target"] = serde_json::json!([1, 3]);
    let mut bad_interval = envelope.clone();
    bad_interval["leases"][0]["expires_at"] = "2026-01-01T00:00:00Z".into();
    let mut unknown_version = envelope.clone();
    unknown_version["schema_version"] = 2.into();
    let mut duplicate = envelope.clone();
    duplicate["items"]
        .as_array_mut()
        .unwrap()
        .push(envelope["items"][0].clone());
    let mut too_many = envelope.clone();
    too_many["audit"] = serde_json::json!(vec![envelope["audit"][0].clone(); 129]);

    let raw = br#"{"data":{"data":{"password":"SYNTHETIC-CANARY"}}}"#;
    let oversized = vec![b' '; 64 * 1024 + 1];
    let duplicates = String::from_utf8(bytes.to_vec()).unwrap().replacen(
        "\"schema_version\": 1",
        "\"schema_version\": 1, \"schema_version\": 1",
        1,
    );
    let invalid = [
        secret,
        positional,
        dangling,
        bad_interval,
        unknown_version,
        duplicate,
        too_many,
    ];
    let encoded = invalid.map(|value| serde_json::to_vec(&value).unwrap());
    for bad in
        encoded
            .iter()
            .map(Vec::as_slice)
            .chain([raw.as_slice(), &oversized, duplicates.as_bytes()])
    {
        let out = pipe(&["metadata"], bad);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }

    let f = Fixture::new();
    let path = f.0.join("snapshot.json");
    fs::write(&path, bytes).unwrap();
    let direct = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["synthetic-vault", "metadata"])
        .stdin(fs::File::open(path).unwrap())
        .output()
        .unwrap();
    assert_eq!(direct.status.code(), Some(1));
    assert!(direct.stdout.is_empty());
}

#[test]
fn snapshot_transport_roundtrip_keeps_only_typed_evidence() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    let f = Fixture::new();
    let file = f.0.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"SYNTHETIC-CANARY").unwrap();
    let direct = run(&["--snapshot"], &[&file]);
    assert!(direct.status.success());
    let transport = |bytes: &[u8]| {
        let mut p = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["from-snapshot", "catalog"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(bytes).unwrap();
        p.wait_with_output().unwrap()
    };
    let decoded = transport(&direct.stdout);
    assert!(decoded.status.success());
    let db = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = f.keys();
    let (path, key, d) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    );
    assert!(run(&["--summary", "--save", path, key, d, "1"], &[&file])
        .status
        .success());
    assert!(!run(&["--snapshot", "--save", path, key, d, "2"], &[&file])
        .status
        .success());
    let saved = cli(&["snapshot", path, key, d, "1"]);
    assert!(saved.status.success());
    assert_eq!(
        transport(&saved.stdout).stdout,
        cli(&["catalog", path, key, d, "1"]).stdout
    );
    for bytes in [&direct.stdout, &saved.stdout] {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("CANARY")
                && !text.contains("location_tag")
                && !text.contains("path")
                && !text.contains("size_bytes")
        );
        let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert_eq!(v["profiles"], serde_json::json!(["dotenv"]));
        for (field, val) in [
            ("profiles", serde_json::json!(["SYNTHETIC-CANARY"])),
            ("completed_ns", serde_json::json!(0)),
            ("profiles", serde_json::json!([])),
            ("path", serde_json::json!("SYNTHETIC-CANARY")),
        ] {
            let old = v.clone();
            v[field] = val;
            let bad = transport(&serde_json::to_vec(&v).unwrap());
            assert_eq!(bad.status.code(), Some(1));
            assert!(bad.stdout.is_empty());
            assert_eq!(bad.stderr, b"{\"error\":\"query_failed\"}\n");
            v = old;
        }
    }
}

#[test]
fn catalog_triage_replays_latest_scopes_and_pages_attention() {
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let f = Fixture::new();
    let keys_path = f.keys();
    let db_path = f.0.join("catalog");
    let source = f.0.join("source");
    let gap = f.0.join("gap");
    for path in [&db_path, &source, &gap] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let db = db_path.to_str().unwrap();
    let keys = keys_path.to_str().unwrap();
    let domain = "domain.synthetic";
    let at = "2099-01-02T00:00:00Z";
    let z = source.join("z-CANARY.env");
    fs::write(&z, []).unwrap();
    let scan =
        |name: &str, path: &Path| run(&["--summary", "--save", db, keys, domain, name], &[path]);
    let annotate = |name, occurrence, event, prior| {
        query(&[
            "annotate", db, keys, domain, name, occurrence, event, prior, "271828", "test",
            "reviewed", at,
        ]);
    };
    let assign = |name, occurrence, event, prior, asset, version| {
        query(&[
            "assign", db, keys, domain, name, occurrence, event, prior, asset, version, at,
        ]);
    };
    let triage = |flags: &[&str]| {
        query(&[&["catalog-triage", db, keys, domain, at], flags].concat())["result"].clone()
    };
    assert!(scan("old-CANARY", &source).status.success());
    annotate("old-CANARY", "occ.00000", "1", "0");
    assign("old-CANARY", "occ.00000", "1", "0", "7", "5");
    assert_eq!(triage(&[])["items"], json!([]));

    fs::write(&z, b"synthetic new size").unwrap();
    fs::write(source.join("a.env"), []).unwrap();
    for n in 0..101 {
        fs::write(source.join(format!("m-{n:03}.env")), []).unwrap();
    }
    assert!(scan("new-CANARY", &source).status.success());
    annotate("new-CANARY", "occ.00000", "2", "0");
    assign("new-CANARY", "occ.00000", "2", "0", "9", "8");
    assign("new-CANARY", "occ.00001", "3", "0", "9", "8");
    assign("new-CANARY", "occ.00001", "4", "3", "0", "0");
    symlink(&z, gap.join("alias-CANARY")).unwrap();
    assert_eq!(scan("gap-CANARY", &gap).status.code(), Some(2));

    let page = triage(&[]);
    let rows = page["items"].as_array().unwrap();
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[0]["scan"], 2);
    assert_eq!(rows[0]["ordinal"], 1);
    assert_eq!(
        rows[0]["membership"],
        json!({"state": "withdrawn", "event": 4})
    );
    assert_eq!(
        page["cutoffs"],
        json!({"scans": 3, "identities": 4, "reviews": 2})
    );
    assert_eq!(page["next_after"], json!({"scan": 2, "position": 101}));
    assert_eq!(page["schema_version"], 1);
    assert!(page.get("profile_filter").is_none());
    let filtered = triage(&["--profile", "dotenv"]);
    assert_eq!(filtered["schema_version"], 2);
    assert_eq!(filtered["profile_filter"], "dotenv");
    assert_eq!(filtered["items"], page["items"]);
    assert_eq!(filtered["next_after"], page["next_after"]);
    let only_gap = triage(&["--profile", "certificate"]);
    assert_eq!(only_gap["items"].as_array().unwrap().len(), 1);
    assert_eq!(only_gap["items"][0]["kind"], "coverage_gap");
    assert_eq!(triage(&["--scans-through", "1"])["items"], json!([]));
    let old_declarations = triage(&["--identities-through", "3", "--reviews-through", "0"]);
    assert_eq!(old_declarations["items"][0]["ordinal"], 0);
    assert_eq!(old_declarations["items"][0]["review"]["event"], Value::Null);
    assert_eq!(
        old_declarations["items"][1]["membership"]["state"],
        "declared"
    );

    let fixed = [
        "--scans-through",
        "3",
        "--identities-through",
        "4",
        "--reviews-through",
        "2",
        "--after",
        "2:101",
    ];
    let tail = triage(&fixed);
    let rows = tail["items"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["ordinal"], 101);
    assert_eq!(
        rows[1],
        json!({
            "kind": "location", "scan": 2, "ordinal": 102, "profile": "dotenv",
            "coverage_complete": true, "membership": {"state": "unassigned"},
            "review": {"event": 1, "state": "reviewed", "owner_known": true, "carried": true, "changed": true}
        })
    );
    assert_eq!(rows[2]["kind"], "coverage_gap");
    assert_eq!(rows[2]["scan"], 3);
    assert_eq!(rows[2]["summary"]["unique_candidates"], 0);
    assert_eq!(rows[2]["summary"]["skipped"], json!({"symlink": 1}));
    assert_eq!(tail["next_after"], Value::Null);

    let export = cli(&[&["triage-snapshot", db, keys, domain, at], &fixed[..]].concat());
    assert!(export.status.success(), "{:?}", export.stderr);
    let redacted = std::str::from_utf8(&export.stdout).unwrap();
    for excluded in ["CANARY", "path", "size_bytes", "location_tag", "271828"] {
        assert!(!redacted.contains(excluded), "{excluded}");
    }
    let mut import = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("from-triage-snapshot")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    import
        .stdin
        .take()
        .unwrap()
        .write_all(&export.stdout)
        .unwrap();
    let imported = import.wait_with_output().unwrap();
    assert!(imported.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&imported.stdout).unwrap()["result"],
        tail
    );
    let file = fs::File::create(f.0.join("regular-output")).unwrap();
    assert_eq!(
        Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["triage-snapshot", db, keys, domain, at])
            .stdout(file)
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .code(),
        Some(1)
    );
    assert_eq!(
        cli(&["triage-snapshot", db, keys, "lab", at]).status.code(),
        Some(1)
    );
    for args in [
        ["--after", "1:0"],
        ["--after", "2:104"],
        ["--after", "2:-1"],
        ["--reviews-through", "-1"],
        ["--scans-through", "4"],
    ] {
        assert_eq!(
            cli(&[&["catalog-triage", db, keys, domain, at], &args[..]].concat())
                .status
                .code(),
            Some(1)
        );
    }

    annotate("new-CANARY", "occ.00102", "3", "1");
    assign("new-CANARY", "occ.00102", "5", "0", "7", "5");
    for n in 0..17 {
        let empty = f.0.join(format!("empty-{n}"));
        fs::create_dir(&empty).unwrap();
        assert!(scan(&format!("empty-{n}"), &empty).status.success());
    }
    assert_eq!(triage(&fixed), tail);
    let remainder = triage(&["--after", "2:101"]);
    let rows = remainder["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["kind"], "coverage_gap");
    assert_eq!(remainder["next_after"], json!({"scan": 17, "position": 0}));
    let empty = triage(&["--after", "17:0"]);
    assert_eq!(empty["items"], json!([]));
    assert_eq!(empty["next_after"], Value::Null);

    fs::write(source.join("zz-CANARY.crt"), []).unwrap();
    assert!(scan("new-profile-CANARY", &source).status.success());
    let flags = ["--profile", "certificate", "--after", "20:0"];
    let filtered = triage(&flags);
    let rows = filtered["items"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["ordinal"], 103);
    assert_eq!(rows[0]["profile"], "certificate");
    assert_eq!(filtered["next_after"], Value::Null);
    let export = cli(&[&["triage-snapshot", db, keys, domain, at], &flags[..]].concat());
    assert!(export.status.success());
    assert!(ds_domain::triage::Page::decode(&export.stdout).is_some());
    for (field, invalid) in [
        ("profile_filter", json!("dotenv")),
        ("profile_filter", Value::Null),
        ("schema_version", json!(1)),
    ] {
        let mut tampered = filtered.clone();
        tampered[field] = invalid;
        assert!(ds_domain::triage::Page::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
    for flags in [
        &["--profile", "secret"] as &[&str],
        &["--profile", "certificate", "--profile", "dotenv"],
    ] {
        assert_eq!(
            cli(&[&["catalog-triage", db, keys, domain, at], flags].concat())
                .status
                .code(),
            Some(1)
        );
    }
}

#[test]
fn local_catalog_triage_replays_a_filtered_metadata_page_through_a_pipe() {
    use ds_domain::triage::{Page, MAX_BYTES};
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let key_dir = fixture.keys();
    let catalog_dir = fixture.0.join("catalog");
    let source = fixture.0.join("source-CANARY");
    for path in [&catalog_dir, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let file = source.join("a-CANARY.crt");
    fs::write(&file, b"synthetic-content-CANARY").unwrap();
    fs::write(source.join("z-CANARY"), []).unwrap();
    symlink(&file, source.join("alias-CANARY")).unwrap();
    let [db, keys, target] = [&catalog_dir, &key_dir, &source].map(|p| p.to_str().unwrap());
    let domain = "domain.local";
    let at = "2099-01-02T00:00:00Z";
    let scan = cli(&[
        "scan",
        "--summary",
        "--save",
        db,
        keys,
        domain,
        "capture-CANARY",
        "--",
        target,
    ]);
    assert_eq!(scan.status.code(), Some(2));
    query(&[
        "annotate",
        db,
        keys,
        domain,
        "capture-CANARY",
        "occ.00000",
        "1",
        "0",
        "784329",
        "service",
        "reviewed",
        at,
    ]);
    query(&[
        "assign",
        db,
        keys,
        domain,
        "capture-CANARY",
        "occ.00000",
        "1",
        "0",
        "7",
        "5",
        at,
    ]);
    let catalog = catalog_dir.join("catalog.sqlite");
    let stored = fs::read(&catalog).unwrap();
    let arguments = [db, keys, domain, at, "--profile", "certificate"];
    let export = [&["triage-snapshot"][..], &arguments].concat();
    let snapshot = cli(&export);
    assert!(snapshot.status.success() && snapshot.stderr.is_empty());
    let text = std::str::from_utf8(&snapshot.stdout).unwrap();
    for excluded in [
        "CANARY",
        "path",
        "size_bytes",
        "location_tag",
        "784329",
        "purpose",
        domain,
    ] {
        assert!(!text.contains(excluded), "{excluded}");
    }
    let wrapped: Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    let direct = query(&[&["catalog-triage"][..], &arguments].concat());
    assert_eq!(direct["synthetic"], false);
    assert_eq!(wrapped, json!({"local_metadata": direct["result"]}));
    assert_eq!(direct["result"]["items"][0]["kind"], "coverage_gap");
    assert_eq!(
        direct["result"]["items"][1]["membership"]["state"],
        "declared"
    );
    assert_eq!(direct["result"]["items"][1]["review"]["owner_known"], true);
    assert_eq!(direct["result"]["items"].as_array().unwrap().len(), 2);

    let replay = |bytes: &[u8]| {
        let mut reader = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .arg("from-triage-snapshot")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        reader.stdin.take().unwrap().write_all(bytes).unwrap();
        reader.wait_with_output().unwrap()
    };
    let reopened = replay(&snapshot.stdout);
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&reopened.stdout).unwrap(),
        direct
    );

    let mut tampered = wrapped.clone();
    tampered["local_metadata"]["items"][1]["profile"] = json!("unprofiled-file");
    let invalid = replay(&serde_json::to_vec(&tampered).unwrap());
    assert_eq!(invalid.status.code(), Some(1));
    assert!(invalid.stdout.is_empty());
    let mut oversized = snapshot.stdout.clone();
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Page::decode_snapshot(&oversized).is_none());
    let duplicate = format!(
        "{{\"local_metadata\":{},\"local_metadata\":{}}}",
        direct["result"], direct["result"]
    );
    assert!(Page::decode_snapshot(duplicate.as_bytes()).is_none());

    let regular = fixture.0.join("regular");
    let file = fs::File::create(&regular).unwrap();
    let redirected = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(export)
        .stdout(file)
        .output()
        .unwrap();
    assert_eq!(redirected.status.code(), Some(1));
    assert_eq!(fs::metadata(&regular).unwrap().len(), 0);
    fs::write(&regular, snapshot.stdout).unwrap();
    let redirected = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .arg("from-triage-snapshot")
        .stdin(fs::File::open(regular).unwrap())
        .output()
        .unwrap();
    assert_eq!(redirected.status.code(), Some(1));
    assert!(redirected.stdout.is_empty());
    assert_eq!(fs::read(catalog).unwrap(), stored);
}

#[test]
fn local_capture_coverage_reports_metadata_readiness_without_observations() {
    use ds_domain::formats::{
        occurrence_review::capture_coverage::Snapshot, MAX_FORMAT_INPUT_BYTES,
    };
    use serde_json::{json, Value};
    use std::os::unix::fs::{symlink, DirBuilderExt};

    let f = Fixture::new();
    let keys_path = f.keys();
    let catalog = f.0.join("catalog");
    let source = f.0.join("source-CANARY");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let small = source.join("a-CANARY.crt");
    let large = source.join("b-CANARY.pem");
    fs::write(&small, b"synthetic-content-CANARY").unwrap();
    fs::File::create(&large)
        .unwrap()
        .set_len(MAX_FORMAT_INPUT_BYTES as u64 + 1)
        .unwrap();
    symlink(&small, source.join("alias-CANARY")).unwrap();
    let [db, keys, root] = [&catalog, &keys_path, &source].map(|p| p.to_str().unwrap());
    let domain = "domain.local";
    let ordinary = cli(&[
        "scan",
        "--summary",
        "--save",
        db,
        keys,
        domain,
        "ordinary",
        root,
    ]);
    assert_eq!(ordinary.status.code(), Some(2));
    let tracked = cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "tracked",
        root,
    ]);
    assert_eq!(tracked.status.code(), Some(2));
    let catalog_file = catalog.join("catalog.sqlite");
    let before = fs::read(&catalog_file).unwrap();
    let args = [
        "capture-format-coverage",
        db,
        keys,
        domain,
        "ordinary",
        "--scan",
        "tracked",
        "--profile",
        "certificate",
        "--through",
        "0",
    ];
    let direct = query(&args);
    assert_eq!(direct["local_metadata"], true);
    assert_eq!(direct["through"], 0);
    let captures = direct["captures"].as_array().unwrap();
    assert_eq!(captures.len(), 2);
    for capture in captures {
        assert_eq!(capture["metadata_complete"], false);
        assert_eq!(capture["coverage"]["observed"], 0);
        assert_eq!(capture["prefix_observed"], 0);
        assert_eq!(capture["candidates"], 2);
        assert_eq!(capture["profile_coverage"]["candidates"], 1);
        assert!(capture["profile_coverage"]
            .get("content_complete")
            .is_none());
    }
    assert_eq!(captures[0]["coverage"]["untracked"], 2);
    let reads = &captures[1]["coverage"];
    if reads["untracked"] == 2 && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none() {
        assert_eq!(reads["awaiting_observation"], 0);
        assert_eq!(reads["above_read_limit"], 0);
    } else {
        assert_eq!(reads["untracked"], 0);
        assert_eq!(reads["awaiting_observation"], 1);
        assert_eq!(reads["above_read_limit"], 1);
        assert_eq!(
            captures[1]["profile_coverage"]["coverage"]["awaiting_observation"],
            1
        );
    }
    let portable = cli(&[&args[..], &["--snapshot"]].concat());
    assert!(portable.status.success());
    assert!(!String::from_utf8_lossy(&portable.stdout).contains("CANARY"));
    let snapshot = Snapshot::decode(&portable.stdout).unwrap();
    assert!(snapshot.is_local_metadata());
    assert_eq!(
        snapshot.profile(),
        Some(ds_domain::snapshot::Profile::Certificate)
    );

    let mut invalid: Value = serde_json::from_slice(&portable.stdout).unwrap();
    invalid["through"] = json!(1);
    assert!(Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    invalid["through"] = json!(0);
    invalid["captures"][0]["coverage"]["untracked"] = json!(1);
    invalid["captures"][0]["coverage"]["observed"] = json!(1);
    assert!(Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let invalid_cutoff = cli(&[&args[..args.len() - 1], &["1"]].concat());
    assert_eq!(invalid_cutoff.status.code(), Some(1));
    assert!(invalid_cutoff.stdout.is_empty());
    let read = cli(&[
        "capture-formats",
        db,
        keys,
        domain,
        "other",
        "other-format",
        "--",
        root,
    ]);
    assert_eq!(read.status.code(), Some(1));
    assert!(read.stdout.is_empty());
    assert_eq!(fs::read(catalog_file).unwrap(), before);
}

#[test]
fn location_reviews_replay_corrections_without_promoting_carried_claims() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    let backup = f.0.join("backup");
    for d in [&dir, &root, &backup] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let file = root.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"synthetic").unwrap();
    let save = |id: &str, path: &Path| run(&["--summary", "--save", db, key, "lab", id], &[path]);
    let first = "2026-03-01T00:00:00Z";
    let earlier = "2026-02-01T00:00:00Z";
    let add = |id: &str, prior: &str, owner: &str, at: &str| {
        cli(&[
            "annotate",
            db,
            key,
            "lab",
            "r1",
            "occ.00000",
            id,
            prior,
            owner,
            "service",
            "reviewed",
            at,
        ])
    };
    assert!(!add("1", "0", "12", first).status.success());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    assert!(save("r1", &root).status.success());
    assert!(add("1", "0", "12", first).status.success());
    assert_eq!(
        add("1", "0", "12", first).stdout,
        add("1", "0", "12", first).stdout
    );
    assert!(!add("1", "0", "13", first).status.success());
    assert!(!add("2", "0", "13", first).status.success());
    assert!(!add("2", "1", "SYNTHETIC-CANARY", first).status.success());
    assert!(!add("2", "1", "13", "bad").status.success());
    assert!(add("2", "1", "13", earlier).status.success());
    assert!(add("1", "0", "12", first).status.success());
    let past = query(&["reviews", db, key, "lab", "r1", earlier, "--through", "1"]);
    assert_eq!(past["page"]["items"][0]["owner"], 0);
    let known = query(&["reviews", db, key, "lab", "r1", first, "--through", "1"]);
    assert_eq!(known["page"]["items"][0]["owner"], 12);
    assert_eq!(known["page"]["items"][0]["requires_review"], false);
    let current = query(&["reviews", db, key, "lab", "r1", first]);
    assert_eq!(current["page"]["items"][0]["owner"], 13);
    assert_eq!(current["page"]["through"], 2);
    assert!(
        !cli(&["reviews", db, key, "lab", "r1", first, "--through", "3"])
            .status
            .success()
    );
    fs::write(&file, b"changed size").unwrap();
    for i in 0..103 {
        fs::write(root.join(format!("0{i}.env")), b"").unwrap();
    }
    assert!(save("r2", &root).status.success());
    let page = query(&["reviews", db, key, "lab", "r2", first]);
    assert_eq!(page["page"]["next_after"], 99);
    assert_eq!(page["page"]["items"].as_array().unwrap().len(), 100);
    let carried = query(&[
        "reviews", db, key, "lab", "r2", first, "--owner", "13", "--state", "reviewed", "--after",
        "99",
    ]);
    let entry = &carried["page"]["items"][0];
    assert_eq!(entry["occurrence"], "occ.00103");
    assert_eq!(entry["size_or_profile_changed"], true);
    assert_eq!(entry["carried_from_another_scan"], true);
    assert_eq!(entry["requires_review"], true);
    assert!(save("other", &file).status.success());
    let other = query(&["reviews", db, key, "lab", "other", first]);
    assert_eq!(other["page"]["items"][0]["owner"], 0);
    let pending = query(&[
        "reviews",
        db,
        key,
        "lab",
        "r2",
        first,
        "--purpose",
        "service",
        "--profile",
        "dotenv",
        "--requires-review",
        "true",
    ]);
    assert_eq!(pending["page"]["items"][0], *entry);
    assert_eq!(entry["profile"], "dotenv");
    assert_eq!(
        query(&[
            "reviews",
            db,
            key,
            "lab",
            "r2",
            first,
            "--requires-review",
            "false"
        ])["page"]["items"],
        serde_json::json!([])
    );
    let annotate = cli(&[
        "annotate",
        db,
        key,
        "lab",
        "r2",
        "occ.00103",
        "3",
        "2",
        "13",
        "service",
        "reviewed",
        first,
    ]);
    assert!(annotate.status.success());
    // Filtering attention must precede the page limit even when the only
    // resolved location occurs after 100 pending entries.
    let resolved = query(&[
        "reviews",
        db,
        key,
        "lab",
        "r2",
        first,
        "--requires-review",
        "false",
    ]);
    assert_eq!(resolved["page"]["items"][0]["occurrence"], "occ.00103");
    assert!(resolved["page"]["next_after"].is_null());
    for (flag, value) in [
        ("--purpose", "other"),
        ("--profile", "CANARY"),
        ("--requires-review", "1"),
    ] {
        assert!(!cli(&["reviews", db, key, "lab", "r2", first, flag, value])
            .status
            .success());
    }
    let events = query(&["events", db, key, "lab", "1"]);
    assert_eq!(events["events"].as_array().unwrap().len(), 2);
    assert_eq!(events["events"][0]["prior"], 1);
    for marker in ["CANARY", "location_tag", "scope", "path_hex"] {
        assert!(!events.to_string().contains(marker));
    }
    let to = backup.to_str().unwrap();
    query(&["copy", db, key, "lab", to, key]);
    assert_eq!(events, query(&["events", to, key, "lab", "1"]));
    assert_eq!(query(&["verify", to, key, "lab"])["verified"], true);
}

#[test]
fn identity_views_replay_location_reviews_at_a_shared_cutoff() {
    use serde_json::{json, Value};
    use std::os::unix::fs::{symlink, DirBuilderExt};
    let f = Fixture::new();
    let keys_path = f.keys();
    let [catalog, root, backup] = ["catalog", "scope", "backup"].map(|p| f.0.join(p));
    for path in [&catalog, &root, &backup] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let (db, key, copy) = (
        catalog.to_str().unwrap(),
        keys_path.to_str().unwrap(),
        backup.to_str().unwrap(),
    );
    let domain = "lab";
    let initial = "2099-01-01T00:00:00Z";
    let earlier = "2099-02-01T00:00:00Z";
    let later = "2099-03-01T00:00:00Z";
    let file = root.join("a-CANARY.env");
    fs::write(&file, b"synthetic").unwrap();
    fs::write(root.join("z-unrelated.env"), []).unwrap();

    let save = |id, source: &Path, exit| {
        let out = run(&["--summary", "--save", db, key, domain, id], &[source]);
        assert_eq!(out.status.code(), Some(exit));
        assert!(out.stderr.is_empty());
    };
    let assign = |run, occurrence, event, asset| {
        query(&[
            "assign", db, key, domain, run, occurrence, event, "0", asset, "5", initial,
        ]);
    };
    let annotate = |run, occurrence, event, prior, owner, state, time| {
        query(&[
            "annotate", db, key, domain, run, occurrence, event, prior, owner, "service", state,
            time,
        ]);
    };
    let view = |dir: &str, instant, options: &[&str]| {
        let mut args = vec!["identity-view", dir, key, domain, "7", instant];
        args.extend_from_slice(options);
        args.extend(["impact", "asset.7"]);
        let result = query(&args);
        for marker in ["CANARY", "location_tag", "path_hex", root.to_str().unwrap()] {
            assert!(!result.to_string().contains(marker));
        }
        result
    };
    let delta = |dir: &str, options: &[&str]| {
        let mut args = vec![
            "identity-impact-diff",
            dir,
            key,
            domain,
            "7",
            earlier,
            later,
        ];
        args.extend_from_slice(options);
        query(&args)
    };

    save("first", &root, 0);
    assign("first", "occ.00000", "1", "7");
    assign("first", "occ.00001", "2", "8");
    annotate("first", "occ.00000", "1", "0", "12", "reviewed", later);
    annotate("first", "occ.00001", "2", "0", "98", "reviewed", later);
    let original = delta(db, &["--with-reviews"]);
    let before = &original["result"]["before"]["identity_view"]["members"][0]["review"];
    assert_eq!(before["event_id"], Value::Null);
    assert_eq!(before["anchor"], Value::Null);
    assert_eq!(before["requires_review"], true);
    let after = &original["result"]["after"]["identity_view"]["members"][0]["review"];
    assert_eq!(after["owner"], 12);
    assert_eq!(after["requires_review"], false);
    assert_eq!(original["result"]["review_changes"], json!(["occ.1.00000"]));
    assert_eq!(
        delta(db, &["--reviews-through", "0"])["result"]["review_changes"],
        json!([])
    );
    assert!(original["result"]["changes"]["changed"]
        .as_array()
        .unwrap()
        .is_empty());

    fs::write(&file, b"synthetic changed size").unwrap();
    fs::write(root.join("0.env"), []).unwrap();
    save("rescan", &root, 0);
    assign("rescan", "occ.00001", "3", "7");
    save("other", &file, 0);
    assign("other", "occ.00000", "4", "7");
    annotate("first", "occ.00000", "3", "1", "13", "investigate", earlier);
    annotate("rescan", "occ.00001", "4", "3", "13", "reviewed", later);

    let pinned = ["--through", "2", "--reviews-through", "2"];
    assert_eq!(delta(db, &pinned), original);
    let fresh = delta(db, &["--with-reviews"]);
    let fresh = &fresh["result"];
    for side in ["before", "after"] {
        assert_eq!(fresh[side]["identity_view"]["reviews_through"], 4);
    }
    let before = &fresh["before"]["identity_view"]["members"];
    let after = &fresh["after"]["identity_view"]["members"];
    let carried = &before[1]["review"];
    assert_eq!(carried["event_id"], 3);
    assert_eq!(carried["state"], "investigate");
    assert_eq!(carried["carried_from_another_scan"], true);
    assert_eq!(carried["size_or_profile_changed"], true);
    assert_eq!(carried["anchor"]["run"], "first");
    assert_eq!(carried["anchor"]["occurrence"], "occ.00000");
    assert_eq!(carried["anchor"]["sequence"], 3);
    assert!(
        carried["anchor"]["effective_ns"].is_number()
            && carried["anchor"]["recorded_ns"].is_number()
    );
    assert_eq!(after[1]["review"]["event_id"], 4);
    assert_eq!(after[1]["review"]["requires_review"], false);
    assert_eq!(after[2]["review"]["event_id"], Value::Null);
    assert_eq!(
        fresh["review_changes"],
        json!(["occ.1.00000", "occ.2.00001"])
    );

    let plain = view(db, later, &[]);
    let reviewed = view(
        db,
        later,
        &["--reviews-through", "4", "--compare-locations", "rescan"],
    );
    assert_eq!(plain["result"], reviewed["result"]);
    assert!(plain["identity_view"].get("reviews_through").is_none());
    assert_eq!(
        reviewed["identity_view"]["members"][0]["location"]["status"],
        "reobserved"
    );
    assert_eq!(
        reviewed["identity_view"]["members"][0]["review"]["event_id"],
        4
    );

    symlink(&file, root.join("symlink.env")).unwrap();
    save("partial", &root, 2);
    assign("partial", "occ.00001", "5", "7");
    annotate("partial", "occ.00001", "5", "4", "13", "reviewed", later);
    let partial = view(db, later, &["--with-reviews"]);
    let review = &partial["identity_view"]["members"][3]["review"];
    assert_eq!(review["event_id"], 5);
    assert_eq!(review["carried_from_another_scan"], false);
    assert_eq!(review["incomplete_source_coverage"], true);
    assert_eq!(review["requires_review"], true);
    for options in [
        &["--reviews-through", "6"][..],
        &["--with-reviews", "--with-reviews"],
        &["--reviews-through", "1", "--reviews-through", "2"],
    ] {
        let mut args = vec!["identity-view", db, key, domain, "7", later];
        args.extend_from_slice(options);
        args.push("overview");
        let result = cli(&args);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
    query(&["copy", db, key, domain, copy, key]);
    assert_eq!(delta(copy, &pinned), original);
    assert_eq!(view(copy, later, &["--with-reviews"]), partial);
}

#[test]
fn bounded_idle_watch_emits_one_summary_and_no_path() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let f = Fixture::new();
    let scope = f.0.join("scope");
    let db = f.0.join("catalog");
    let keys = f.keys();
    for path in [&scope, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(scope.join("SYNTHETIC-CANARY.env"), b"synthetic").unwrap();
    let extensionless = scope.join("unprofiled-CANARY");
    fs::write(&extensionless, b"synthetic-content-CANARY").unwrap();
    fs::set_permissions(&extensionless, fs::Permissions::from_mode(0o000)).unwrap();
    let [dir, db, keys] = [&scope, &db, &keys].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let idle = cli(&["watch", "1", dir, "--save", db, keys, domain, "idle"]);
    assert!(idle.status.success());
    let json = std::str::from_utf8(&idle.stdout).unwrap();
    let lines: Vec<serde_json::Value> = json
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["update"]["coverage"]["unique_candidates"], 2);
    assert_eq!(lines[0]["update"]["coverage"]["unprofiled_candidates"], 1);
    assert_eq!(
        lines[0]["update"]["coverage"]["profile_registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(lines[0]["saved_run"], "idle-1");
    assert_eq!(lines[1]["end"], "elapsed");
    assert!(!json.contains("CANARY") && !json.contains("path_hex"));
    let snapshot = query(&["snapshot", db, keys, domain, "idle-1"]);
    assert_eq!(snapshot["summary"], lines[0]["update"]["coverage"]);
    assert_eq!(
        snapshot["profiles"],
        serde_json::json!(["dotenv", "unprofiled-file"])
    );
    assert!(!snapshot.to_string().contains("CANARY"));
    for args in [
        ["watch", "0", dir],
        ["watch", "61", dir],
        ["watch", "1", "/proc"],
    ] {
        assert_eq!(cli(&args).status.code(), Some(1));
    }
}

#[test]
fn watch_observes_formats_for_each_saved_version_and_stops_cleanly() {
    use serde_json::Value;
    use std::{
        io::{BufRead, BufReader},
        os::unix::{fs::DirBuilderExt, process::CommandExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let key_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    fs::create_dir_all(root_path.join("hot")).unwrap();
    fs::create_dir(root_path.join("cold")).unwrap();
    let changed = root_path.join("hot/data-CANARY");
    fs::write(&changed, br#"{"token":"first-CANARY"}"#).unwrap();
    let header = root_path.join("cold/archive-CANARY");
    fs::write(&header, b"SQLite format 3\0").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(header)
        .unwrap()
        .set_len(16384)
        .unwrap();
    let [db, keys, root] = [&db_path, &key_path, &root_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .process_group(0)
        .args([
            "watch",
            "4",
            root,
            "--save",
            db,
            keys,
            domain,
            "watched",
            "--observe-formats",
            "--with-headers",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut frames = lines.map(|line| {
        let line = line.unwrap();
        assert!(!line.contains("CANARY") && !line.contains("path_hex"));
        serde_json::from_str::<Value>(&line).unwrap()
    });
    let first = frames.next().unwrap();
    assert_eq!(first["saved_run"], "watched-1", "{first}");
    assert_eq!(
        first["update"]["coverage"]["profile_registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(first["observation"]["status"], "completed");
    assert_eq!(first["observation"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        first["observation"]["items"][0]["format_run"],
        "watched-1-00000"
    );
    fs::write(&changed, b"[fixture]\nexample='second-CANARY'\n").unwrap();
    let update = loop {
        let event = frames.next().expect("expected a second capture");
        assert!(event.get("end").is_none(), "{event}");
        if event["saved_run"].is_string() {
            break event;
        }
    };
    assert_eq!(update["update"]["selective"], false);
    assert_eq!(update["observation"]["status"], "completed");
    assert_eq!(update["observation"]["items"].as_array().unwrap().len(), 2);
    let later = update["saved_run"].as_str().unwrap();

    // SAFETY: the negative PID targets only the process group created above.
    assert_eq!(
        unsafe { libc::kill(-i32::try_from(child.id()).unwrap(), libc::SIGINT) },
        0
    );
    let end = frames.find(|frame| frame.get("end").is_some()).unwrap();
    assert_eq!(end["end"], "cancelled");
    let done = child.wait_with_output().unwrap();
    assert_eq!(done.status.code(), Some(2), "{done:?}");
    assert!(done.stderr.is_empty());

    let earlier_header = query(&[
        "list-occurrence-formats",
        db,
        keys,
        domain,
        "watched-1",
        "occ.00000",
    ]);
    assert_eq!(earlier_header["items"][0]["sample"]["prefix_only"], true);
    let compared = query(&[
        "reconcile-formats",
        db,
        keys,
        domain,
        "watched-1",
        later,
        "--by-file-object",
        "--format-status",
        "changed",
    ]);
    let items = compared["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["object_evidence"], "matched_at_same_location");
    assert_eq!(
        items[0]["first"]["observation"]["sample"]["observations"][0],
        "json-object"
    );
    assert_eq!(
        items[0]["second"]["observation"]["sample"]["observations"][0],
        "toml"
    );
    query(&["verify", db, keys, domain]);
}

#[test]
fn watch_keeps_the_capture_when_a_format_batch_is_refused() {
    use ds_domain::formats::{Format, FormatSnapshot};
    use serde_json::Value;
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let key_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope");
    fs::DirBuilder::new().mode(0o700).create(&db_path).unwrap();
    fs::create_dir(&root_path).unwrap();
    fs::write(
        root_path.join("extensionless"),
        br#"{"token":"value-CANARY"}"#,
    )
    .unwrap();
    let [db, keys, root] = [&db_path, &key_path, &root_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let at = "2099-06-02T00:00:00Z";
    let existing = FormatSnapshot::new(at, vec![(Format::OtherText, false)]).unwrap();
    let mut store = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["put-format", db, keys, domain, "trial-1-00000"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    store
        .stdin
        .take()
        .unwrap()
        .write_all(&existing.encode().unwrap())
        .unwrap();
    assert!(store.wait_with_output().unwrap().status.success());

    let run = cli(&[
        "watch",
        "1",
        root,
        "--observe-formats",
        "--save",
        db,
        keys,
        domain,
        "trial",
    ]);
    assert_eq!(run.status.code(), Some(2), "{run:?}");
    assert!(run.stderr.is_empty());
    let lines = std::str::from_utf8(&run.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["saved_run"], "trial-1");
    assert_eq!(lines[0]["observation"]["status"], "batch_refused");
    assert_eq!(lines[1]["end"], "elapsed");
    assert_eq!(lines[1]["observation_partial"], true);

    let recovered = query(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "trial-1",
        at,
        "recovered",
        "--all",
        "--",
        root,
    ]);
    assert_eq!(recovered["items"][0]["status"], "observed");
    let saved = cli(&["get-format", db, keys, domain, "trial-1-00000"]);
    assert_eq!(FormatSnapshot::decode(&saved.stdout).unwrap(), existing);
    query(&["verify", db, keys, domain]);

    assert!(!cli(&["watch", "1", root, "--record-move-evidence"])
        .status
        .success());
    let recorded = cli(&[
        "watch",
        "1",
        root,
        "--record-move-evidence",
        "--profile-registry",
        "4",
        "--save",
        db,
        keys,
        domain,
        "inventory",
    ]);
    assert!(recorded.status.success(), "{recorded:?}");
    let metadata_row: Value =
        serde_json::from_slice(recorded.stdout.split(|byte| *byte == b'\n').next().unwrap())
            .unwrap();
    assert_eq!(metadata_row["saved_run"], "inventory-1");
    assert!(metadata_row.get("observation").is_none());
    let observed = query(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "inventory-1",
        at,
        "after-watch",
        "--",
        root,
    ]);
    assert_eq!(observed["items"][0]["status"], "observed");
}

#[test]
fn watch_persists_selective_reconciliation_with_unchanged_evidence() {
    use std::{io::BufRead, os::unix::fs::DirBuilderExt, process::Stdio};
    let f = Fixture::new();
    let scope = f.0.join("scope");
    let hot = scope.join("hot");
    let cold = scope.join("cold");
    fs::create_dir_all(&hot).unwrap();
    fs::create_dir(&cold).unwrap();
    let old = hot.join("SYNTHETIC-CANARY.env");
    fs::write(&old, b"synthetic").unwrap();
    fs::write(cold.join("settings.toml"), b"synthetic").unwrap();
    let db = f.0.join("db");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    let keys = f.keys();
    let (db, keys, scope) = (
        db.to_str().unwrap(),
        keys.to_str().unwrap(),
        scope.to_str().unwrap(),
    );
    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args([
            "watch",
            "2",
            scope,
            "--save",
            db,
            keys,
            "lab",
            "watch",
            "--profile-registry",
            "2",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut updates = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || {
        let line = updates.next().unwrap().unwrap();
        assert!(!line.contains("CANARY") && !line.contains("path_hex"));
        serde_json::from_str::<serde_json::Value>(&line).unwrap()
    };
    let first = next();
    assert_eq!(first["saved_run"], "watch-1");
    assert_eq!(first["update"]["coverage"]["profile_registry_version"], 2);
    fs::rename(old, hot.join("example.pem")).unwrap();
    let changed = next();
    assert_eq!(changed["saved_run"], "watch-2");
    assert_eq!(changed["update"]["selective"], true);
    assert_eq!(changed["update"]["entries_checked"], 2);
    assert_eq!(changed["update"]["coverage"]["profile_registry_version"], 2);
    assert_eq!(next()["end"], "elapsed");
    assert!(child.wait().unwrap().success());
    let before = query(&["overview", db, keys, "lab", "watch-1"]).to_string();
    let after = query(&["overview", db, keys, "lab", "watch-2"]).to_string();
    assert!(before.contains("dotenv") && before.contains("structured-config"));
    assert!(after.contains("crypto-material") && after.contains("structured-config"));
    assert!(!after.contains("dotenv") && !after.contains("CANARY"));
}

#[test]
fn timeline_knowledge_cutoff_and_review_evidence() {
    let a = "2025-12-31T23:59:59Z";
    let b = "2026-01-01T00:00:00Z";
    let history = query(&["demo", "timeline", "asset.a", a, b]);
    let items = history["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 5);
    assert!(items
        .iter()
        .all(|i| i["transition"] == "began" && i["start_from_observation"] == true));
    let earlier = query(&["demo", "timeline", "asset.a", a, b, "--known-at", a]);
    assert_eq!(earlier["result"]["total"], 0);
    for args in [
        vec!["demo", "timeline", "asset.a", b, a],
        vec!["demo", "timeline", "asset.a", a, b, "--known-at"],
        vec![
            "demo",
            "timeline",
            "asset.a",
            a,
            b,
            "--known-at",
            a,
            "extra",
        ],
    ] {
        assert!(!cli(&args).status.success());
    }
    let report = query(&["demo", "review", b]);
    assert_eq!(report["result"]["policy_version"], "builtin.v2");
    let findings = report["result"]["findings"].as_array().unwrap();
    let rotation = findings
        .iter()
        .find(|f| f["rule"] == "rotation_with_recorded_occurrence")
        .unwrap();
    assert_eq!(rotation["observation_ids"][0], "obs.2");
    assert_eq!(rotation["related_id"], "occ.copy");
    assert!(!findings
        .iter()
        .any(|f| f["rule"] == "rotation_with_recorded_consumer"));
}

#[test]
fn candidate_limit_preserves_partial_coverage_for_sqlite_and_pipes() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    for i in 0..3 {
        fs::write(root.join(format!("SYNTHETIC-CANARY-{i}.env")), b"").unwrap();
    }
    let (db, key, path) = (
        dir.to_str().unwrap(),
        keys.to_str().unwrap(),
        root.to_str().unwrap(),
    );
    for invalid in ["0", "1000001", "bad"] {
        assert_eq!(
            cli(&["scan", "--max-candidates", invalid, path])
                .status
                .code(),
            Some(1)
        );
    }
    let exact = query(&["scan", "--summary", "--max-candidates", "3", path]);
    assert_eq!(exact["complete_within_requested_scope"], true);
    let save = cli(&[
        "scan",
        "--summary",
        "--max-candidates",
        "2",
        "--save",
        db,
        key,
        "lab",
        "r1",
        path,
    ]);
    assert_eq!(save.status.code(), Some(2));
    let coverage = query(&["coverage", db, key, "lab", "r1"]);
    assert_eq!(coverage["unique_candidates"], 2);
    assert_eq!(coverage["skipped"]["budget_exhausted"], 1);
    assert_eq!(coverage["stopped_by"], "candidate_limit");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&save.stdout).unwrap(),
        coverage
    );
    assert_eq!(coverage["complete_within_requested_scope"], false);
    let wire = cli(&["scan", "--snapshot", "--max-candidates", "2", path]);
    assert_eq!(wire.status.code(), Some(2));
    let snapshot: serde_json::Value = serde_json::from_slice(&wire.stdout).unwrap();
    assert_eq!(snapshot["summary"], coverage);
    assert!(!snapshot.to_string().contains("CANARY"));
}

#[test]
fn move_candidates_page_validated_renames_and_survive_encrypted_copy() {
    use serde_json::Value;
    use std::os::unix::fs::DirBuilderExt;

    let f = Fixture::new();
    let keys = f.keys();
    let catalog = f.0.join("catalog");
    let copied = f.0.join("copy");
    let root = f.0.join("SYNTHETIC-SCOPE-CANARY");
    let before = root.join("before");
    let after = root.join("after");
    for path in [&catalog, &copied, &root, &before, &after] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let keys = keys.to_str().unwrap();
    let catalog = catalog.to_str().unwrap();
    let copied = copied.to_str().unwrap();
    let domain = "domain.synthetic";
    let scan = |run: &str, scope: &Path, record: bool| {
        let mut args = vec!["scan", "--summary", "--save", catalog, keys, domain, run];
        if record {
            args.push("--record-move-evidence");
        }
        args.push(scope.to_str().unwrap());
        query(&args)
    };
    for index in 0..101 {
        fs::write(before.join(format!("case-{index:03}.env")), []).unwrap();
    }
    let one = before.join("changed.env");
    fs::write(&one, []).unwrap();
    fs::write(root.join("stable.env"), []).unwrap();
    let hard = before.join("hard.env");
    fs::write(&hard, []).unwrap();
    fs::hard_link(&hard, f.0.join("external-link.env")).unwrap();
    let copy_source = before.join("copied.env");
    fs::write(&copy_source, b"SYNTHETIC-CONTENT-CANARY").unwrap();
    assert_eq!(scan("first", &root, true)["unique_candidates"], 105);
    for index in 0..101 {
        let name = format!("case-{index:03}.env");
        fs::rename(before.join(&name), after.join(&name)).unwrap();
    }
    fs::rename(&one, after.join("changed.json")).unwrap();
    fs::rename(&hard, after.join("hard.env")).unwrap();
    fs::copy(&copy_source, after.join("copied.env")).unwrap();
    fs::remove_file(copy_source).unwrap();
    assert_eq!(scan("second", &root, true)["unique_candidates"], 105);
    scan("different-scope", &after, true);
    scan("no-evidence", &root, false);

    let fetch = |dir: &str, cursor: Option<&str>| {
        let mut args = vec!["move-candidates", dir, keys, domain, "first", "second"];
        if let Some(cursor) = cursor {
            args.extend(["--after", cursor]);
        }
        let result = query(&args);
        let wire = result.to_string();
        for forbidden in [
            "CANARY",
            "location_tag",
            "object_tag",
            "epoch_tag",
            "boot_id",
            "size_bytes",
        ] {
            assert!(!wire.contains(forbidden));
        }
        assert_eq!(result["schema_version"], 1);
        result["page"].clone()
    };
    let page = fetch(catalog, None);
    assert_eq!(page["evidence"], "possible_move");
    assert_eq!(page["first_complete"], true);
    assert_eq!(page["second_complete"], true);
    if page["first_tagged"] == 0 && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none() {
        assert_eq!(page["second_tagged"], 0);
        assert!(page["items"].as_array().unwrap().is_empty());
        return;
    }
    assert_eq!(page["first_tagged"], 104);
    assert_eq!(page["second_tagged"], 104);
    assert_eq!(page["items"].as_array().unwrap().len(), 100);
    let cursor = page["next_after"].as_u64().unwrap().to_string();
    let tail = fetch(catalog, Some(&cursor));
    assert!(tail["next_after"].is_null());
    assert_eq!(tail["items"].as_array().unwrap().len(), 2);
    let changed = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(tail["items"].as_array().unwrap())
        .filter(|pair| pair["metadata_changed"] == true)
        .collect::<Vec<&Value>>();
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0]["first"]["profile"], "dotenv");
    assert_eq!(changed[0]["second"]["profile"], "structured-config");
    query(&["copy", catalog, keys, domain, copied, keys]);
    assert_eq!(fetch(copied, None), page);
    assert_eq!(fetch(copied, Some(&cursor)), tail);
    for (a, b) in [
        ("second", "first"),
        ("first", "no-evidence"),
        ("first", "different-scope"),
    ] {
        let refused = cli(&["move-candidates", catalog, keys, domain, a, b]);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
}

#[test]
fn catalog_profile_pages_match_the_mixed_portable_inventory() {
    use std::{io::Write, process::Stdio};

    let fixture = Fixture::new();
    fs::write(fixture.0.join("a.env"), b"EXAMPLE=fixture\n").unwrap();
    fs::write(fixture.0.join("z.env"), b"EXAMPLE=fixture\n").unwrap();
    for ordinal in 0..102 {
        fs::write(fixture.0.join(format!("b{ordinal:03}-CANARY")), b"").unwrap();
    }
    let portable = cli(&["scan", "--snapshot", "--", fixture.0.to_str().unwrap()]);
    assert!(portable.status.success(), "{portable:?}");
    let invoke = |args: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(["from-snapshot", "catalog"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(&portable.stdout);
        child.wait_with_output().unwrap()
    };
    let list = |args: &[&str]| {
        let out = invoke(args);
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let output = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!output.contains("CANARY") && !output.contains("path_hex"));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()["result"].clone()
    };
    let first = list(&["--profile", "unprofiled-file"]);
    assert_eq!(first["page"]["items"].as_array().unwrap().len(), 100);
    assert_eq!(first["page"]["items"][0]["id"], "occ.00001");
    let after = first["page"]["next_after_id"].as_str().unwrap();
    assert_eq!(after, "occ.00100");
    let second = list(&["--profile", "unprofiled-file", after]);
    assert_eq!(second["page"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(second["page"]["items"][0]["id"], "occ.00101");
    assert_eq!(second["page"]["items"][1]["id"], "occ.00102");
    assert!(second["page"]["next_after_id"].is_null());
    let rule = format!(
        "profile.v{}.unprofiled-file",
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    let evidence = second["observations"].as_array().unwrap();
    assert_eq!(evidence.len(), 2);
    assert!(evidence
        .iter()
        .all(|obs| { obs["method"] == "metadata" && obs["rule_id"] == rule }));
    let dotenv = list(&["--profile", "dotenv"]);
    assert_eq!(dotenv["page"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(dotenv["page"]["items"][0]["id"], "occ.00000");
    assert_eq!(dotenv["page"]["items"][1]["id"], "occ.00103");
    assert_eq!(list(&[after])["page"]["items"][0]["id"], "occ.00101");
    for args in [
        &["--profile"][..],
        &["--profile", "unrecognised"],
        &["--profile", "unprofiled-file", after, "extra"],
    ] {
        let out = invoke(args);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn default_inventory_tracks_extensionless_files_through_verified_format_evidence() {
    use ds_domain::{graph::Method, snapshot::Snapshot, CandidateKind, Evidence, ScanReport};
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let root = fixture.0.join("root-CANARY");
    let db = fixture.0.join("catalog");
    for path in [&root, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let hidden = root.join("z-CANARY");
    fs::write(&hidden, br#"{"token":"value-CANARY"}"#).unwrap();
    fs::write(root.join("a.env"), b"EXAMPLE=fixture\n").unwrap();
    let [root, hidden, db, keys] = [&root, &hidden, &db, &keys].map(|path| path.to_str().unwrap());
    let summary = query(&["scan", "--summary", "--", root]);
    assert_eq!(
        summary["profile_registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(summary["unique_candidates"], 2);
    assert_eq!(summary["unmatched_regular_file_visits"], 1);
    assert_eq!(summary["unprofiled_candidates"], 1);
    assert_eq!(summary["content_examined"], false);
    assert_eq!(
        summary,
        query(&[
            "scan",
            "--summary",
            "--profile-registry",
            &ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION.to_string(),
            "--",
            root
        ])
    );
    let inventory = query(&["scan", "--", root]);
    let report: ScanReport = serde_json::from_value(inventory).unwrap();
    assert!(report.structurally_valid() && report.complete_within_requested_scope);
    assert_eq!(report.unmatched_regular_file_visits, 1);
    assert_eq!(report.candidates.len(), 2);
    let unprofiled = &report.candidates[1];
    assert_eq!(unprofiled.profile_id, "unprofiled-file");
    assert_eq!(unprofiled.kind, CandidateKind::UnprofiledFile);
    assert_eq!(unprofiled.evidence, Evidence::MetadataOnly);
    assert_eq!(unprofiled.path_hex, ds_domain::path_hex(hidden.as_bytes()));

    let limited = cli(&["scan", "--summary", "--max-candidates", "1", "--", root]);
    assert_eq!(limited.status.code(), Some(2));
    let limited: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_eq!(limited["complete_within_requested_scope"], false);
    assert_eq!(limited["skipped"]["budget_exhausted"], 1);
    let portable = cli(&["scan", "--snapshot", "--", root]);
    assert!(portable.status.success() && portable.stderr.is_empty());
    let view: Value = serde_json::from_slice(&portable.stdout).unwrap();
    assert_eq!(view["summary"]["schema_version"], 2);
    assert_eq!(view["summary"]["content_examined"], false);
    assert_eq!(view["summary"]["unprofiled_candidates"], 1);
    let snapshot = Snapshot::decode(&portable.stdout).unwrap();
    let graph = snapshot.graph().unwrap();
    assert_eq!(graph.graph().observations[1].method, Method::Metadata);
    assert_eq!(
        graph.graph().observations[1].rule_id,
        format!(
            "profile.v{}.unprofiled-file",
            ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
        )
    );
    let mut invalid = view.clone();
    invalid["profiles"][1] = json!("dotenv");
    assert!(Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let mut legacy = view;
    legacy["summary"]["schema_version"] = json!(1);
    legacy["summary"]["profile_registry_version"] = json!(3);
    legacy["summary"]["unmatched_regular_file_visits"] = json!(0);
    legacy["summary"]
        .as_object_mut()
        .unwrap()
        .remove("unprofiled_candidates");
    assert!(Snapshot::decode(&serde_json::to_vec(&legacy).unwrap()).is_none());

    let pipe = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let output = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!output.contains("CANARY") && !output.contains("path_hex"));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let overview = pipe(&["from-snapshot", "overview"], &portable.stdout);
    assert_eq!(overview["result"]["unprofiled_occurrences"], 1);
    assert_eq!(overview["result"]["filename_profiles"], json!({"dotenv":1}));

    let domain = "domain.synthetic";
    let effective = "2099-06-02T00:00:00Z";
    let observed = "2099-06-01T00:00:00Z";
    let previous = query(&[
        "scan",
        "--summary",
        "--profile-registry",
        "3",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "legacy",
        "--",
        root,
    ]);
    assert_eq!(previous["profile_registry_version"], 3);
    assert_eq!(previous["unique_candidates"], 1);
    assert_eq!(previous["unmatched_regular_file_visits"], 1);
    assert!(previous.get("unprofiled_candidates").is_none());
    let captured = query(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "inventory",
        "--",
        root,
    ]);
    assert_eq!(captured["unprofiled_candidates"], 1);
    let local = query(&[
        "catalog",
        db,
        keys,
        domain,
        "inventory",
        "--profile",
        "unprofiled-file",
    ]);
    let portable_page = pipe(
        &["from-snapshot", "catalog", "--profile", "unprofiled-file"],
        &portable.stdout,
    );
    assert_eq!(local["result"]["page"], portable_page["result"]["page"]);
    let empty = query(&[
        "catalog",
        db,
        keys,
        domain,
        "legacy",
        "--profile",
        "unprofiled-file",
    ]);
    assert_eq!(empty["result"]["page"]["items"], json!([]));
    assert_eq!(query(&["coverage", db, keys, domain, "legacy"]), previous);
    let incompatible = cli(&["reconcile", db, keys, domain, "legacy", "inventory"]);
    assert_eq!(incompatible.status.code(), Some(1));
    assert!(incompatible.stdout.is_empty());
    query(&[
        "assign",
        db,
        keys,
        domain,
        "inventory",
        "occ.00001",
        "1",
        "0",
        "7",
        "1",
        effective,
    ]);
    let receipt = query(&[
        "observe-identity-format",
        db,
        keys,
        domain,
        "1",
        "0",
        observed,
        effective,
        "verified",
        hidden,
    ]);
    assert_eq!(receipt["verified_file_version"], true);
    let stored = cli(&["get-format", db, keys, domain, "verified"]);
    assert!(stored.status.success());
    let saved = pipe(
        &[
            "from-format-snapshot",
            "find-evidence",
            "credential-value-literal",
        ],
        &stored.stdout,
    );
    assert_eq!(
        saved["result"]["page"]["items"].as_array().unwrap().len(),
        1
    );
    let identity = cli(&[
        "identity-snapshot",
        db,
        keys,
        domain,
        "7",
        effective,
        "--with-format-evidence",
    ]);
    assert!(identity.status.success(), "{identity:?}");
    let matches = pipe(
        &[
            "from-identity-snapshot",
            "find-evidence",
            "credential-value-literal",
        ],
        &identity.stdout,
    );
    assert_eq!(
        matches["result"]["declarations"].as_object().unwrap().len(),
        1
    );
    assert_eq!(
        matches["result"]["declarations"]["occ.2.00001"]["source_verification"],
        "recorded_file_version"
    );
    let legacy_resume = query(&[
        "capture-formats",
        db,
        keys,
        domain,
        "legacy",
        "legacy-formats",
        "--",
        root,
    ]);
    assert_eq!(legacy_resume["capture"]["reused"], true);
    assert_eq!(legacy_resume["capture"]["coverage"], previous);
    let legacy_items = legacy_resume["observation"]["items"].as_array().unwrap();
    assert_eq!(legacy_items.len(), 1);
    assert_eq!(legacy_items[0]["status"], "observed");
    query(&["verify", db, keys, domain]);

    let observed = query(&[
        "synthetic-format-files",
        observed,
        "--profile-registry",
        "4",
        "--",
        hidden,
    ]);
    assert_eq!(observed["filename"]["profiles"], json!([null]));
    assert_eq!(observed["samples"], json!([["json_object", true]]));
}

#[test]
fn observes_format_only_for_the_recorded_file_version_and_identity_event() {
    use ds_domain::{
        file_objects::history::Page,
        formats::FormatSnapshot,
        identity_lineage::snapshot::{comparison::ComparisonSnapshot, IdentitySnapshot},
    };
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt, MetadataExt},
        process::Stdio,
        time::{Duration, UNIX_EPOCH},
    };

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let copied = fixture.0.join("copy");
    let root = fixture.0.join("scope-CANARY");
    for path in [&db, &copied, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let file = root.join("original-CANARY.env");
    let other = fixture.0.join("other-CANARY.env");
    let symlink_path = fixture.0.join("link-CANARY.env");
    let literal = br#"{"token":"value-CANARY"}"#;
    let edited = br#"{"token":"other-CANARY"}"#;
    assert_eq!(literal.len(), edited.len());
    fs::write(&file, literal).unwrap();
    fs::write(&other, literal).unwrap();
    symlink(&file, &symlink_path).unwrap();
    let mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let restore_mtime = |source: &Path| {
        fs::OpenOptions::new()
            .write(true)
            .open(source)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(mtime))
            .unwrap();
    };
    restore_mtime(&file);
    let original = fs::metadata(&file).unwrap();
    let (db, copied, keys, root) = (
        db.to_str().unwrap(),
        copied.to_str().unwrap(),
        keys.to_str().unwrap(),
        root.to_str().unwrap(),
    );
    let domain = "domain.synthetic";
    let observed = "2099-06-01T00:00:00Z";
    let effective = "2099-06-02T00:00:00Z";
    let scan = |run, track| {
        let mut args = vec!["scan", "--summary", "--save", db, keys, domain, run];
        if track {
            args.push("--record-move-evidence");
        }
        args.push(root);
        query(&args);
    };
    let assign = |run, event, version| {
        query(&[
            "assign",
            db,
            keys,
            domain,
            run,
            "occ.00000",
            event,
            "0",
            "7",
            version,
            effective,
        ]);
    };
    let observe = |event, prior, run, source: &Path| {
        cli(&[
            "observe-identity-format",
            db,
            keys,
            domain,
            event,
            prior,
            observed,
            effective,
            run,
            source.to_str().unwrap(),
        ])
    };
    let read = |catalog, run| cli(&["get-format", catalog, keys, domain, run]);
    let refuse = |out: std::process::Output, run| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
        let missing = read(db, run);
        assert_eq!(missing.status.code(), Some(1));
        assert!(missing.stdout.is_empty());
    };
    scan("first", true);
    assign("first", "1", "1");
    refuse(observe("1", "0", "wrong-path", &other), "wrong-path");
    refuse(
        observe("1", "0", "unsafe-link", &symlink_path),
        "unsafe-link",
    );

    let bound = observe("1", "0", "verified-first", &file);
    assert!(
        bound.status.success() && bound.stderr.is_empty(),
        "{bound:?}"
    );
    let receipt: Value = serde_json::from_slice(&bound.stdout).unwrap();
    assert_eq!(receipt, json!({"sequence":1,"verified_file_version":true}));
    assert_eq!(
        observe("1", "0", "verified-first", &file).stdout,
        bound.stdout
    );
    let format = read(db, "verified-first");
    assert!(format.status.success());
    let snapshot = FormatSnapshot::decode(&format.stdout).unwrap();
    assert_eq!(
        snapshot.sample_evidence(0).unwrap().observations,
        [
            "json-object",
            "potential-credential-field",
            "credential-value-literal",
        ]
    );
    assert!(!String::from_utf8_lossy(&format.stdout).contains("CANARY"));
    let view = query(&[
        "identity-view",
        db,
        keys,
        domain,
        "7",
        effective,
        "--with-format-evidence",
        "find-evidence",
        "credential-value-literal",
    ]);
    assert_eq!(view["result"]["declarations"].as_object().unwrap().len(), 1);
    let evidence = &view["result"]["declarations"]["occ.1.00000"];
    assert_eq!(evidence["source_verification"], "recorded_file_version");
    let identity = |catalog, at| {
        cli(&[
            "identity-snapshot",
            catalog,
            keys,
            domain,
            "7",
            at,
            "--with-format-evidence",
        ])
    };
    let saved = identity(db, effective);
    assert!(saved.status.success(), "{saved:?}");
    let page: Value = serde_json::from_slice(&saved.stdout).unwrap();
    assert_eq!(page["schema_version"], 3);
    let verified = "/formats/declarations/0";
    let mut invalid_prefix = page.clone();
    invalid_prefix["formats"]["declarations"][0]["sample"]["prefix_only"] = json!(true);
    invalid_prefix["formats"]["declarations"][0]["sample"]["observations"] =
        json!(["sqlite-header", "prefix-sample"]);
    assert!(IdentitySnapshot::decode_page(&serde_json::to_vec(&invalid_prefix).unwrap()).is_none());
    for (field, invalid) in [
        ("/schema_version".to_owned(), json!(2)),
        (format!("{verified}/source_verification"), json!(null)),
        (format!("{verified}/source_verification"), json!("verified")),
        (format!("{verified}/sample"), json!(null)),
        (format!("{verified}/sample/position"), json!(1)),
        (
            format!("{verified}/sample/observed_at"),
            json!("2000-01-01T00:00:00Z"),
        ),
    ] {
        let mut tampered = page.clone();
        *tampered.pointer_mut(&field).unwrap() = invalid;
        assert!(
            IdentitySnapshot::decode_page(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    refuse(observe("1", "0", "must-roll-back", &file), "must-roll-back");

    let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["__verified-format-worker", file.to_str().unwrap(), observed])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&[0; 104]).unwrap();
    let refused_worker = child.wait_with_output().unwrap();
    assert_eq!(refused_worker.status.code(), Some(1));
    assert!(refused_worker.stdout.is_empty());

    fs::write(&file, edited).unwrap();
    restore_mtime(&file);
    let changed = fs::metadata(&file).unwrap();
    assert_eq!(changed.modified().unwrap(), original.modified().unwrap());
    assert_eq!(changed.ino(), original.ino());
    assert_ne!(
        (changed.ctime(), changed.ctime_nsec()),
        (original.ctime(), original.ctime_nsec())
    );
    refuse(observe("1", "1", "same-size-edit", &file), "same-size-edit");
    scan("second", true);
    assign("second", "2", "2");
    assert_eq!(
        cli(&[
            "declare-identity-format",
            db,
            keys,
            domain,
            "2",
            "0",
            effective,
            "verified-first",
            "0"
        ])
        .status
        .code(),
        Some(1)
    );
    let fresh = observe("2", "0", "verified-second", &file);
    assert!(fresh.status.success(), "{fresh:?}");
    fs::rename(&other, &file).unwrap();
    restore_mtime(&file);
    refuse(observe("2", "2", "replacement", &file), "replacement");
    scan("not-tracked", false);
    assign("not-tracked", "3", "3");
    refuse(
        observe("3", "0", "untracked-version", &file),
        "untracked-version",
    );

    let history = |catalog| {
        cli(&[
            "file-object-history-snapshot",
            catalog,
            keys,
            domain,
            "first",
            "occ.00000",
            "--identity-at",
            effective,
            "--with-format-evidence",
        ])
    };
    let projected = history(db);
    assert!(projected.status.success(), "{projected:?}");
    let page: Value = serde_json::from_slice(&projected.stdout).unwrap();
    assert_eq!(page["schema_version"], 4);
    assert_eq!(page["format_evidence"]["origin"], *evidence);
    let mut invalid = page.clone();
    invalid["schema_version"] = json!(3);
    assert!(Page::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    let mut invalid = page;
    invalid["format_evidence"]["origin"]["sample"]["observed_at"] = json!("2000-01-01T00:00:00Z");
    assert!(Page::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    let later = "2099-06-03T00:00:00Z";
    query(&[
        "declare-identity-format",
        db,
        keys,
        domain,
        "1",
        "1",
        later,
        "--clear",
    ]);
    let paired = cli(&[
        "identity-comparison-snapshot",
        db,
        keys,
        domain,
        "7",
        effective,
        later,
        "--with-format-evidence",
    ]);
    assert!(paired.status.success(), "{paired:?}");
    let snapshot = ComparisonSnapshot::decode(&paired.stdout).unwrap();
    let changed = snapshot.format_changes().unwrap().changes.unwrap();
    assert_eq!(changed.len(), 1);
    assert_eq!(serde_json::to_value(&changed[0].before).unwrap(), *evidence);
    let withdrawn = changed[0].after.as_ref().unwrap();
    assert!(withdrawn.sample.is_none() && withdrawn.source_verification.is_none());
    for bytes in [&saved.stdout, &projected.stdout, &paired.stdout] {
        let exported = std::str::from_utf8(bytes).unwrap();
        for forbidden in ["CANARY", "verified-first", "location_tag", "change_tag"] {
            assert!(!exported.contains(forbidden));
        }
    }

    query(&["verify", db, keys, domain]);
    query(&["copy", db, keys, domain, copied, keys]);
    query(&["verify", copied, keys, domain]);
    assert_eq!(read(copied, "verified-first").stdout, format.stdout);
    assert_eq!(history(copied).stdout, history(db).stdout);
    assert_eq!(
        cli(&[
            "declare-identity-format",
            copied,
            keys,
            domain,
            "3",
            "0",
            effective,
            "verified-second",
            "0"
        ])
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn observed_file_versions_commit_as_an_ordered_atomic_batch() {
    use ds_domain::formats::{FormatSnapshot, MAX_SAMPLES};
    use serde_json::{json, Value};
    use std::os::unix::fs::DirBuilderExt;

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("scope");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let observed = "2099-06-01T00:00:00Z";
    let effective = "2099-06-02T00:00:00Z";
    let largest = [b'x'; ds_discovery::formats::MAX_INPUT];
    let rows: Vec<_> = (0..MAX_SAMPLES)
        .map(|index| {
            let name = if index == 1 {
                "01-CANARY.env".to_owned()
            } else {
                format!("{index:02}-CANARY")
            };
            let path = Path::new(root).join(name);
            let bytes: &[u8] = match index {
                0 => br#"{"token":"value-CANARY"}"#,
                1 => b"SQLite format 3\0",
                last if last == MAX_SAMPLES - 1 => &largest,
                _ => b"synthetic",
            };
            fs::write(&path, bytes).unwrap();
            [
                (index + 1).to_string(),
                "0".into(),
                format!("batch-{index}"),
                path.into_os_string().into_string().unwrap(),
            ]
        })
        .collect();
    let capture = query(&[
        "scan",
        "--summary",
        "--profile-registry",
        "4",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "inventory",
        "--",
        root,
    ]);
    assert_eq!(capture["unique_candidates"], MAX_SAMPLES);
    assert_eq!(capture["unprofiled_candidates"], MAX_SAMPLES - 1);
    for (index, row) in rows.iter().enumerate() {
        query(&[
            "assign",
            db,
            keys,
            domain,
            "inventory",
            &format!("occ.{index:05}"),
            &row[0],
            "0",
            "7",
            "1",
            effective,
        ]);
    }
    let all: Vec<_> = rows
        .iter()
        .map(|row| row.each_ref().map(String::as_str))
        .collect();
    let observe = |rows: &[[&str; 4]]| {
        let mut args = vec![
            "observe-identity-formats",
            db,
            keys,
            domain,
            observed,
            effective,
            "--",
        ];
        args.extend(rows.iter().flatten().copied());
        cli(&args)
    };
    let assert_refused = |out: std::process::Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    };
    let get = |run| cli(&["get-format", db, keys, domain, run]);
    let [first, second] = [all[0], all[1]];
    let mut stale = first;
    stale[1] = "9";
    assert_refused(observe(&[second, stale]));
    assert_refused(get(first[2]));
    assert_refused(get(second[2]));
    for index in [0, 2, 3] {
        let mut duplicate = second;
        duplicate[index] = first[index];
        assert_refused(observe(&[first, duplicate]));
    }
    assert_refused(get(first[2]));
    assert_refused(get(second[2]));
    assert_refused(observe(&[]));

    let pair = [second, first];
    let saved = observe(&pair);
    assert!(
        saved.status.success() && saved.stderr.is_empty(),
        "{saved:?}"
    );
    let receipts: Value = serde_json::from_slice(&saved.stdout).unwrap();
    assert_eq!(
        receipts,
        json!({"items":[
            {"sequence":1,"verified_file_version":true},
            {"sequence":2,"verified_file_version":true}
        ]})
    );
    assert_eq!(observe(&pair).stdout, saved.stdout);
    for (row, label) in [(first, "json-object"), (second, "sqlite-header")] {
        let output = get(row[2]);
        assert!(output.status.success());
        let saved = FormatSnapshot::decode(&output.stdout).unwrap();
        assert_eq!(saved.sample_evidence(0).unwrap().observations[0], label);
        assert!(saved.sample_evidence(1).is_none());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    }

    let mut too_many = all.clone();
    too_many.push(["65", "0", "extra", first[3]]);
    assert_refused(observe(&too_many));
    let full = observe(&all);
    assert!(full.status.success() && full.stderr.is_empty(), "{full:?}");
    let receipts: Value = serde_json::from_slice(&full.stdout).unwrap();
    let items = receipts["items"].as_array().unwrap();
    assert_eq!(items.len(), MAX_SAMPLES);
    assert_eq!(items[0]["sequence"], 2);
    assert_eq!(items[1]["sequence"], 1);
    assert_eq!(items[MAX_SAMPLES - 1]["sequence"], MAX_SAMPLES);

    let mut next = second;
    next[1] = "1";
    next[2] = "new-for-second";
    fs::write(first[3], b"modified synthetic file").unwrap();
    assert_refused(observe(&[next, first]));
    assert_refused(get(next[2]));
    query(&["verify", db, keys, domain]);
}

#[test]
fn verifies_an_unprofiled_occurrence_before_declaring_its_identity() {
    use serde_json::{json, Value};
    use std::os::unix::fs::DirBuilderExt;

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let copied = fixture.0.join("copy");
    let root = fixture.0.join("scope");
    for path in [&db, &copied, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let first = root.join("a-CANARY");
    let second = root.join("b-CANARY.env");
    fs::write(&first, br#"{"token":"value-CANARY"}"#).unwrap();
    fs::write(&second, b"SQLite format 3\0").unwrap();
    let [db, copied, keys, root, first, second] =
        [&db, &copied, &keys, &root, &first, &second].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let observed = "2099-06-01T00:00:00Z";
    let effective = "2099-06-02T00:00:00Z";
    for scan in ["capture", "later-capture"] {
        let report = query(&[
            "scan",
            "--summary",
            "--profile-registry",
            "4",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            scan,
            "--",
            root,
        ]);
        assert_eq!(report["unprofiled_candidates"], 1);
    }
    let observe = |at, rows: &[[&str; 3]]| {
        let mut args = vec![
            "observe-occurrence-formats",
            db,
            keys,
            domain,
            "capture",
            at,
            "--",
        ];
        args.extend(rows.iter().flatten().copied());
        cli(&args)
    };
    let list = |dir, occurrence, after| {
        cli(&[
            "list-occurrence-formats",
            dir,
            keys,
            domain,
            "capture",
            occurrence,
            after,
        ])
    };
    let refuse = |out: std::process::Output| {
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    };
    let decoded = |out: std::process::Output| -> Value {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let selected = [
        ["occ.00001", "other-report", second],
        ["occ.00000", "selected-report", first],
    ];
    assert_eq!(
        decoded(list(db, "occ.00000", "0")),
        json!({"items":[],"next_after":null})
    );
    refuse(observe("2000-01-01T00:00:00Z", &selected));
    refuse(observe(observed, &[["occ.00000", "wrong-path", second]]));
    let saved = observe(observed, &selected);
    assert_eq!(observe(observed, &selected).stdout, saved.stdout);
    assert_eq!(
        decoded(saved),
        json!({"items":[
            {"sequence":1,"verified_file_version":true},
            {"sequence":2,"verified_file_version":true}
        ]})
    );
    let member = decoded(list(db, "occ.00000", "0"));
    assert_eq!(member["items"][0]["format_run"], "selected-report");
    assert_eq!(
        member["items"][0]["source_verification"],
        "recorded_file_version"
    );
    assert_eq!(
        member["items"][0]["sample"]["observations"][0],
        "json-object"
    );
    assert_eq!(
        decoded(list(db, "occ.00001", "0"))["items"][0]["sample"]["observations"][0],
        "sqlite-header"
    );
    refuse(observe(
        observed,
        &[
            ["occ.00000", "rollback", first],
            ["occ.00001", "selected-report", second],
        ],
    ));
    refuse(cli(&["get-format", db, keys, domain, "rollback"]));

    for index in 0..16 {
        let run = format!("extra-{index}");
        decoded(observe(observed, &[["occ.00000", &run, first]]));
    }
    let begin = decoded(list(db, "occ.00000", "0"));
    assert_eq!(begin["items"].as_array().unwrap().len(), 16);
    assert_eq!(begin["next_after"], 17);
    let end = decoded(list(db, "occ.00000", "17"));
    assert_eq!(end["items"].as_array().unwrap().len(), 1);
    assert_eq!(end["items"][0]["sequence"], 18);
    assert_eq!(end["next_after"], Value::Null);

    for (scan, occurrence, event, asset) in [
        ("capture", "occ.00000", "1", "7"),
        ("capture", "occ.00001", "2", "8"),
        ("later-capture", "occ.00000", "3", "9"),
    ] {
        query(&[
            "assign", db, keys, domain, scan, occurrence, event, "0", asset, "1", effective,
        ]);
    }
    let attach = |event| {
        cli(&[
            "declare-identity-format",
            db,
            keys,
            domain,
            event,
            "0",
            effective,
            "selected-report",
            "0",
        ])
    };
    refuse(attach("2"));
    refuse(attach("3"));
    refuse(cli(&[
        "observe-identity-format",
        db,
        keys,
        domain,
        "1",
        "0",
        observed,
        effective,
        "selected-report",
        first,
    ]));
    fs::write(first, b"edited since the first read").unwrap();
    refuse(observe(observed, &[["occ.00000", "stale", first]]));
    assert_eq!(decoded(attach("1")), json!({"sequence":1}));
    let view = query(&[
        "identity-view",
        db,
        keys,
        domain,
        "7",
        effective,
        "--with-format-evidence",
        "find-evidence",
        "json-object",
    ]);
    assert_eq!(
        view["result"]["declarations"]["occ.1.00000"]["source_verification"],
        "recorded_file_version"
    );
    query(&["verify", db, keys, domain]);
    query(&["copy", db, keys, domain, copied, keys]);
    query(&["verify", copied, keys, domain]);
    assert_eq!(
        list(db, "occ.00000", "0").stdout,
        list(copied, "occ.00000", "0").stdout
    );
}

#[test]
fn identity_impact_replays_verified_formats_for_exact_occurrences() {
    use ds_domain::formats::MAX_FORMAT_INPUT_BYTES;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let copy = fixture.0.join("copy");
    let root = fixture.0.join("scope");
    for path in [&catalog, &copy, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let whole = root.join("a-CANARY");
    let prefix = root.join("b-CANARY");
    fs::write(
        &whole,
        br#"{"enabled":true,"database":"postgresql://triage-user:ASSOCIATION-CANARY@db.example.invalid/config"}"#,
    )
    .unwrap();
    let mut large = vec![0; MAX_FORMAT_INPUT_BYTES + 1];
    large[..16].copy_from_slice(b"SQLite format 3\0");
    fs::write(&prefix, large).unwrap();
    let [db, copy, keys, root, whole, prefix] =
        [&catalog, &copy, &keys_path, &root, &whole, &prefix].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let effective = "2099-06-01T00:00:00Z";
    let end = "2099-06-02T00:00:00Z";
    let observed = "2099-06-03T00:00:00Z";
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    for run in ["original", "same-files"] {
        query(&[
            "scan",
            "--summary",
            "--profile-registry",
            "4",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            run,
            "--",
            root,
        ]);
    }
    for (run, occurrence, event) in [
        ("original", "occ.00000", "1"),
        ("original", "occ.00001", "2"),
        ("same-files", "occ.00000", "3"),
    ] {
        query(&[
            "assign", db, keys, domain, run, occurrence, event, "0", "7", event, effective,
        ]);
    }
    let invoke = |args: &[&str], input: Option<&Value>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dumbest-security"));
        command
            .env_clear()
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if input.is_some() {
            command.stdin(Stdio::piped());
        }
        let mut child = command.spawn().unwrap();
        if let Some(input) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&serde_json::to_vec(input).unwrap())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };
    let decode = |out: std::process::Output| -> Value {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let raw = std::str::from_utf8(&out.stdout).unwrap();
        for marker in ["CANARY", "report-first", "report-prefix", "report-repeat"] {
            assert!(!raw.contains(marker), "{marker}");
        }
        serde_json::from_str(raw).unwrap()
    };
    let attach = |run, declarations: Vec<Value>| {
        let receipt = decode(invoke(
            &["lineage-snapshot", db, keys, domain, run],
            Some(&json!(declarations)),
        ));
        decode(invoke(
            &["put-lineage", db, keys, domain, run],
            Some(&receipt),
        ));
    };
    let declaration = |workload, occurrence, expires| {
        json!({
            "workload": workload,
            "occurrence": occurrence,
            "observed_ns": ns(observed),
            "valid_from_ns": ns(effective),
            "valid_to_ns": expires,
        })
    };
    let mut references: Vec<_> = (1..=34)
        .map(|workload| declaration(workload, 0, Some(ns(end))))
        .collect();
    references.push(declaration(35, 1, Some(ns(end))));
    attach("original", references);
    attach("same-files", vec![declaration(36, 0, None)]);

    let observe = |rows: &[&str]| {
        let mut args = vec![
            "observe-occurrence-formats",
            db,
            keys,
            domain,
            "original",
            observed,
            "--with-headers",
            "--",
        ];
        args.extend_from_slice(rows);
        query(&args);
    };
    let impact = |dir, at, refs, cutoff, label, workload_after| {
        let mut args = vec![
            "identity-view",
            dir,
            keys,
            domain,
            "7",
            at,
            "--through",
            "3",
            "--references-through",
            refs,
            "--verified-formats-through",
            cutoff,
            "impact-verified-evidence",
            label,
        ];
        args.extend(workload_after);
        decode(cli(&args))
    };
    observe(&["occ.00000", "report-first", whole]);
    let pinned = impact(db, effective, "2", "1", "json-object", None);
    let result = &pinned["result"];
    assert_eq!(result["page_member_count"], 3);
    assert_eq!(result["observed_member_count"], 1);
    assert_eq!(result["prefix_only_member_count"], 0);
    assert_eq!(result["incomplete_source_coverage"], false);
    assert_eq!(result["absence_is_not_proof"], true);
    assert_eq!(result["workload_count"], 34);
    assert_eq!(result["workloads"].as_array().unwrap().len(), 32);
    assert_eq!(
        result["members"]["occ.1.00000"]["observation"]["sequence"],
        1
    );
    assert_eq!(
        result["members"]["occ.1.00000"]["observation"]["sample"]["observed_at"],
        observed
    );
    assert_eq!(result["members"].as_object().unwrap().len(), 1);
    let uri = impact(
        db,
        effective,
        "2",
        "1",
        "credential-pattern-uri-user-password",
        None,
    );
    assert_eq!(uri["result"]["members"], result["members"]);
    assert_eq!(uri["result"]["workloads"], result["workloads"]);
    assert!(pinned["identity_view"]["members"][0]
        .get("format_evidence")
        .is_none());
    let after = result["next_after_workload"].as_str().unwrap();
    let tail = impact(db, effective, "2", "1", "json-object", Some(after));
    assert_eq!(tail["result"]["workloads"].as_array().unwrap().len(), 2);
    assert!(tail["result"]["next_after_workload"].is_null());

    observe(&[
        "occ.00001",
        "report-prefix",
        prefix,
        "occ.00000",
        "report-repeat",
        whole,
    ]);
    assert_eq!(impact(db, effective, "2", "1", "json-object", None), pinned);
    let fresh = impact(db, effective, "2", "3", "sqlite-header", None);
    assert_eq!(fresh["result"]["observed_member_count"], 2);
    assert_eq!(fresh["result"]["prefix_only_member_count"], 1);
    assert_eq!(fresh["result"]["workloads"][0]["id"], "workload.1.35");
    assert_eq!(
        fresh["result"]["members"]["occ.1.00001"]["observation"]["sample"]["prefix_only"],
        true
    );
    let fresh_whole = impact(db, effective, "2", "3", "json-object", None);
    assert_eq!(
        fresh_whole["result"]["members"]["occ.1.00000"]["observation"]["sequence"],
        3
    );
    assert_eq!(
        impact(db, end, "2", "3", "json-object", None)["result"]["workload_count"],
        0
    );
    assert_eq!(
        impact(db, effective, "0", "3", "json-object", None)["result"]["workload_count"],
        0
    );
    assert_eq!(
        impact(db, effective, "2", "0", "json-object", None)["result"]["observed_member_count"],
        0
    );

    let archive = decode(cli(&[
        "identity-snapshot",
        db,
        keys,
        domain,
        "7",
        effective,
        "--through",
        "3",
        "--references-through",
        "2",
        "--with-format-evidence",
        "--verified-formats-through",
        "3",
    ]));
    assert_eq!(archive["schema_version"], 4);
    assert!(archive["formats"]["declarations"]
        .as_array()
        .unwrap()
        .is_empty());
    let replay = [
        "from-identity-snapshot",
        "impact-verified-evidence",
        "sqlite-header",
    ];
    let reopened = decode(invoke(&replay, Some(&archive)));
    assert_eq!(reopened["result"], fresh["result"]);
    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/verified_formats/through", json!(1)),
        ("/verified_formats/observations/0/capture", json!(2)),
        ("/verified_formats/observations/0/ordinal", json!(2)),
        ("/verified_formats/observations/0/sample/position", json!(1)),
        (
            "/verified_formats/observations/0/sample/observed_at",
            json!("2000-01-01T00:00:00Z"),
        ),
        ("/verified_formats/observations/1/sequence", json!(3)),
        (
            "/verified_formats/observations/1/sample/prefix_only",
            json!(false),
        ),
    ] {
        let mut tampered = archive.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        let out = invoke(&replay, Some(&tampered));
        assert_eq!(out.status.code(), Some(1), "{field}");
        assert!(out.stdout.is_empty(), "{field}");
    }
    query(&[
        "assign",
        db,
        keys,
        domain,
        "original",
        "occ.00000",
        "4",
        "1",
        "7",
        "9",
        end,
    ]);
    let comparison_options = [
        "7",
        effective,
        end,
        "--through",
        "4",
        "--references-through",
        "2",
        "--verified-formats-through",
        "3",
    ];
    let mut options = vec!["identity-comparison-snapshot", db, keys, domain];
    options.extend(comparison_options);
    let comparison = decode(cli(&options));
    assert_eq!(comparison["schema_version"], 3);
    assert_eq!(
        comparison["before"][0]["verified_formats"],
        comparison["after"][0]["verified_formats"]
    );

    let filter = [
        "from-identity-comparison-snapshot",
        "workloads",
        "--verified-evidence",
        "json-object",
    ];
    let workload_diff = decode(invoke(&filter, Some(&comparison)));
    let rows = workload_diff["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 32);
    for row in rows {
        assert_eq!(row["kind"], "earlier_only");
        assert_eq!(
            row["before"]["references"][0]["verified_format_sequence"],
            3
        );
        assert!(row["before"]["references"][0]
            .get("format_sequence")
            .is_none());
        let change = &row["reference_changes"][0];
        assert_eq!(change["boundary"]["kind"], "ended");
        assert_eq!(change["membership"]["kind"], "version_changed");
        assert_eq!(change["membership"]["after"]["version_id"], "version.7.9");
        assert_eq!(change["verified_format"]["ordinal"], 0);
    }
    let cursor = workload_diff["result"]["next_after"].as_str().unwrap();
    let mut tail = filter.to_vec();
    tail.push(cursor);
    let rest = decode(invoke(&tail, Some(&comparison)));
    assert_eq!(rest["result"]["items"].as_array().unwrap().len(), 2);
    let mut direct = vec!["identity-impact-diff", db, keys, domain];
    direct.extend(comparison_options);
    direct.extend(["--verified-evidence", "json-object"]);
    assert_eq!(decode(cli(&direct)), workload_diff);
    direct.extend(["--workloads-after", cursor]);
    assert_eq!(decode(cli(&direct)), rest);

    let prefix_filter = [
        "from-identity-comparison-snapshot",
        "workloads",
        "--verified-evidence",
        "sqlite-header",
    ];
    let headers = decode(invoke(&prefix_filter, Some(&comparison)));
    assert_eq!(
        headers["result"]["verified_evidence"]["before"],
        json!({"members":3, "observed":2, "prefix_only":1})
    );
    assert_eq!(headers["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        headers["result"]["items"][0]["workload_id"],
        "workload.1.35"
    );
    let report = &headers["result"]["items"][0]["reference_changes"][0]["verified_format"];
    assert_eq!(report["sample"]["prefix_only"], true);
    assert_eq!(report["sequence"], 2);
    let put = [
        "put-identity-comparison",
        db,
        keys,
        domain,
        "verified-impact",
    ];
    let update_report = |candidate: &mut Value, value: &str| {
        candidate["verified_formats"]["observations"][0]["sample"]["observed_at"] = json!(value);
    };
    let mut unsupported = comparison.clone();
    for endpoint in ["before", "after"] {
        update_report(&mut unsupported[endpoint][0], "2099-06-05T00:00:00Z");
    }
    // Both endpoints still agree and the redacted report is structurally valid.
    decode(invoke(&filter, Some(&unsupported)));
    let refused = invoke(&put, Some(&unsupported));
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        query(&["list-identity-comparisons", db, keys, domain])["runs"],
        json!([])
    );
    for _ in 0..2 {
        assert_eq!(
            decode(invoke(&put, Some(&comparison))),
            json!({"stored":true})
        );
    }
    observe(&["occ.00000", "report-newer", whole]);
    assert_eq!(
        decode(invoke(&put, Some(&comparison))),
        json!({"stored":true})
    );
    let summaries = query(&["list-identity-comparisons", db, keys, domain]);
    assert_eq!(summaries["runs"][0]["verified_formats_through"], 3);
    query(&["verify", db, keys, domain]);
    query(&["copy", db, keys, domain, copy, keys]);
    assert_eq!(
        impact(copy, effective, "2", "1", "json-object", None),
        pinned
    );
    let saved = decode(cli(&[
        "get-identity-comparison",
        copy,
        keys,
        domain,
        "verified-impact",
    ]));
    assert_eq!(decode(invoke(&filter, Some(&saved))), workload_diff);
}

#[test]
fn reviewed_workloads_follow_unique_recorded_objects_across_captures() {
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let copy = fixture.0.join("copy");
    let root = fixture.0.join("scope");
    for path in [&catalog, &copy, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let original = root.join("a-CANARY");
    let moved = root.join("m-CANARY");
    fs::write(&original, br#"{"enabled":true}"#).unwrap();
    fs::write(root.join("z-CANARY"), br#"{"enabled":false}"#).unwrap();
    let [db, copy, keys, scope] =
        [&catalog, &copy, &keys_path, &root].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let capture = |run, prefix| {
        query(&[
            "capture-formats",
            db,
            keys,
            domain,
            run,
            prefix,
            "--",
            scope,
        ])
    };
    capture("earlier", "report-before");
    fs::rename(&original, &moved).unwrap();
    fs::write(&moved, b"enabled = true\n").unwrap();
    fs::write(&original, br#"{"enabled":true}"#).unwrap();
    capture("later", "report-after");
    let moves = query(&["move-candidates", db, keys, domain, "earlier", "later"]);
    if moves["page"]["first_tagged"] == 0 && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none() {
        return;
    }
    assert_eq!(moves["page"]["items"].as_array().unwrap().len(), 1);

    let start = "2099-06-01T00:00:00Z";
    let end = "2099-06-02T00:00:00Z";
    let observed = "2099-06-03T00:00:00Z";
    let reviewed = "2099-06-04T00:00:00Z";
    for (run, occurrence, event, version, effective) in [
        ("earlier", "occ.00000", "1", "5", start),
        ("earlier", "occ.00001", "2", "7", start),
        ("later", "occ.00000", "3", "9", end),
        ("later", "occ.00001", "4", "8", end),
        ("later", "occ.00002", "5", "7", end),
    ] {
        query(&[
            "assign", db, keys, domain, run, occurrence, event, "0", "7", version, effective,
        ]);
    }
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declaration = |workload, occurrence, valid_from, valid_to| {
        json!({
            "workload":workload,
            "occurrence":occurrence,
            "observed_ns":ns(observed),
            "valid_from_ns":ns(valid_from),
            "valid_to_ns":valid_to
        })
    };
    let invoke = |args: &[&str], value: &Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(value).unwrap())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let decode = |out: std::process::Output| -> Value {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let wire = std::str::from_utf8(&out.stdout).unwrap();
        for marker in [
            "CANARY",
            "report-before",
            "report-after",
            "object_tag",
            "location_tag",
        ] {
            assert!(!wire.contains(marker), "{marker}");
        }
        serde_json::from_str(wire).unwrap()
    };
    for (run, declarations) in [
        (
            "earlier",
            json!([
                declaration(17, 0, start, Some(ns(end))),
                declaration(8, 1, start, Some(ns(end)))
            ]),
        ),
        (
            "later",
            json!([
                declaration(17, 0, end, None),
                declaration(3, 1, end, None),
                declaration(8, 2, end, None)
            ]),
        ),
    ] {
        let snapshot = decode(invoke(
            &["lineage-snapshot", db, keys, domain, run],
            &declarations,
        ));
        decode(invoke(&["put-lineage", db, keys, domain, run], &snapshot));
    }
    let args = [
        "identity-comparison-snapshot",
        db,
        keys,
        domain,
        "7",
        start,
        end,
        "--through",
        "5",
        "--references-through",
        "2",
        "--with-verified-formats",
    ];
    let earlier = "reference.1.17.00000";
    let later = "reference.2.3.00001";
    let pair = ["--review-workload-pair", earlier, later, reviewed];
    let unmatched = decode(cli(&args));
    let workloads = ["from-identity-comparison-snapshot", "workloads"];
    assert_eq!(
        decode(invoke(&workloads, &unmatched))["result"]["items"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    for refused in [
        vec![
            "--review-workload-pair",
            earlier,
            "reference.2.17.00000",
            reviewed,
        ],
        vec![
            "--review-workload-pair",
            earlier,
            "reference.2.9.00001",
            reviewed,
        ],
        vec!["--review-workload-pair", earlier, later, end],
        vec![
            "--review-workload-pair",
            "reference.01.17.00000",
            later,
            reviewed,
        ],
        [pair, pair].concat(),
    ] {
        let out = cli(&[args.as_slice(), refused.as_slice()].concat());
        assert_eq!(out.status.code(), Some(1), "{refused:?}");
        assert!(out.stdout.is_empty());
    }
    let same_path = [
        "--review-workload-pair",
        "reference.1.8.00001",
        "reference.2.8.00002",
        reviewed,
    ];
    let export_object = |first, second| {
        cli(&[
            "export-workload-object-source",
            db,
            keys,
            domain,
            first,
            second,
            "901",
            "310",
        ])
    };
    let source = decode(export_object(earlier, later));
    assert_eq!(source["location"], "different_location");
    assert_eq!(source["earlier"]["source_capture"], 1);
    assert_eq!(source["later"]["source_capture"], 2);
    assert_eq!(source["earlier"]["run"], 901);
    assert_eq!(source["later"]["run"], 310);
    assert_eq!(source["earlier"]["ordinal"], 0);
    assert_eq!(source["later"]["ordinal"], 1);
    assert_eq!(
        decode(export_object(same_path[1], same_path[2]))["location"],
        "same_location"
    );
    let replaced = export_object(earlier, "reference.2.17.00000");
    assert_eq!(replaced.status.code(), Some(1));
    assert!(replaced.stdout.is_empty());
    let snapshot = decode(cli(&[args.as_slice(), &pair, &same_path].concat()));
    assert_eq!(snapshot["schema_version"], 4);
    assert_eq!(snapshot["workload_reviews"].as_array().unwrap().len(), 2);
    let output = decode(invoke(&workloads, &snapshot));
    let changes = output["result"]["items"].as_array().unwrap();
    assert_eq!(changes.len(), 3);
    let moved_change = &changes[0];
    assert_eq!(moved_change["workload_id"], "workload.1.17");
    assert_eq!(moved_change["kind"], "versions_changed");
    assert_eq!(
        moved_change["before"]["references"][0]["reference_id"],
        earlier
    );
    assert_eq!(
        moved_change["after"]["references"][0]["reference_id"],
        later
    );
    assert_eq!(moved_change["before"]["versions"], json!(["version.7.5"]));
    assert_eq!(moved_change["after"]["versions"], json!(["version.7.8"]));
    assert_eq!(
        moved_change["workload_review"]["object_location"],
        "different_location"
    );
    assert_eq!(changes[1]["kind"], "evidence_changed");
    assert_eq!(
        changes[1]["workload_review"]["object_location"],
        "same_location"
    );
    assert_eq!(changes[2]["workload_id"], "workload.2.17");
    assert_eq!(changes[2]["kind"], "later_only");
    assert!(changes[2].get("workload_review").is_none());
    assert_eq!(
        moved_change["reference_changes"][0]["boundary"]["kind"],
        "ended"
    );
    assert_eq!(
        moved_change["reference_changes"][1]["boundary"]["kind"],
        "began"
    );

    let verified = decode(invoke(
        &[
            "from-identity-comparison-snapshot",
            "workloads",
            "--verified-evidence",
            "json-object",
        ],
        &snapshot,
    ));
    assert_eq!(verified["result"]["items"][0]["kind"], "earlier_only");
    assert_eq!(
        verified["result"]["items"][0]["workload_review"]["after"]["workload"],
        3
    );
    let put = [
        "put-identity-comparison",
        db,
        keys,
        domain,
        "reviewed-workloads",
    ];
    let mut unsupported = snapshot.clone();
    let moved_review = unsupported["workload_reviews"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|review| review["before"]["workload"] == 17)
        .unwrap();
    assert_eq!(moved_review["object_location"], "different_location");
    moved_review["object_location"] = json!("same_location");
    decode(invoke(&workloads, &unsupported));
    let refused = invoke(&put, &unsupported);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert_eq!(
        query(&["list-identity-comparisons", db, keys, domain])["runs"],
        json!([])
    );
    for _ in 0..2 {
        assert_eq!(decode(invoke(&put, &snapshot)), json!({"stored":true}));
    }
    let listed = query(&["list-identity-comparisons", db, keys, domain]);
    assert_eq!(listed["runs"][0]["workload_review_count"], 2);
    query(&["verify", db, keys, domain]);
    query(&["copy", db, keys, domain, copy, keys]);
    query(&["verify", copy, keys, domain]);
    let archived = decode(cli(&[
        "get-identity-comparison",
        copy,
        keys,
        domain,
        "reviewed-workloads",
    ]));
    assert_eq!(decode(invoke(&workloads, &archived)), output);
}

#[test]
fn capture_format_impact_includes_targets_beyond_the_first_review_page() {
    use ds_domain::{
        formats::occurrence_review::{
            capture_impact::{Snapshot, MAX_BYTES},
            transfer::Batch,
        },
        graph::timestamp,
    };
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("scope");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths: Vec<_> = (0..18)
        .map(|ordinal| root.join(format!("{ordinal:02}-CANARY")))
        .collect();
    for path in &paths {
        fs::write(path, br#"{"token":"fixture-CANARY"}"#).unwrap();
    }
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let scope = [db, keys, domain, "scope"];
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let accepted = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty());
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        out.stdout
    };
    let decode = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    query(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "scope",
        "--",
        root,
    ]);
    let first = paths[0].to_str().unwrap();
    let last = paths[17].to_str().unwrap();
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    let later = "2099-06-04T00:00:00Z";
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "scope",
        observed,
        "--",
        "occ.00000",
        "first-observation",
        first,
        "occ.00017",
        "last-observation",
        last,
    ]);
    let observed_ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = [(7,0), (7,17), (8,17), (9,16)].map(|(workload, occurrence)| {
        json!({"workload":workload,"occurrence":occurrence,"observed_ns":observed_ns,"valid_from_ns":observed_ns})
    });
    let lineage = accepted(pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &scope].concat(), &lineage));

    let command = [
        "capture-format-impact",
        db,
        keys,
        domain,
        "scope",
        "credential-value-literal",
        "--as-of",
        effective,
    ];
    let run = |options: &[&str]| accepted(cli(&[&command[..], options].concat()));
    let direct = decode(&run(&[]));
    let result = &direct["result"];
    assert_eq!(result["capture"]["candidates"], 18);
    assert_eq!(result["through"], 2);
    assert_eq!(result["references_through"], 1);
    assert_eq!(
        result["reference_coverage"],
        json!({"declared":4,"receipt":1})
    );
    assert_eq!(result["referenced_occurrences"], 3);
    assert_eq!(result["referenced_unobserved"], 1);
    assert_eq!(result["referenced_observed_after_known_at"], 0);
    assert_eq!(result["workloads"], json!([7, 8]));
    let positions: Vec<_> = result["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["position"]["ordinal"].as_u64().unwrap())
        .collect();
    assert_eq!(positions, [0, 17]);

    let export = [&["export-occurrence-formats"][..], &scope].concat();
    let transfer = |options: &[&str]| pipe(&[export.as_slice(), options].concat(), b"");
    let selection = ["--", "occ.00017", "occ.00000"];
    let evidence = accepted(transfer(&selection));
    let batch = Batch::decode(&evidence).unwrap();
    assert_eq!(
        batch.scan(),
        ds_domain::scan_lineage::ScanLineage::decode(&lineage)
            .unwrap()
            .scan()
    );
    let anchors: Vec<_> = batch
        .observations()
        .iter()
        .map(|observation| (observation.ordinal, observation.source_sequence))
        .collect();
    assert_eq!(anchors, [(0, 1), (17, 2)]);
    for options in [
        &["--", "occ.00000", "occ.00000"][..],
        &["--", "occ.00000", "occ.00016"],
        &["--", "occ.00018"],
        &["--through", "1", "--", "occ.00017"],
    ] {
        let refused = transfer(options);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }

    let snapshot = run(&["--snapshot"]);
    assert!(Snapshot::decode(&snapshot).is_some());
    let read = ["from-capture-format-impact"];
    assert_eq!(decode(&accepted(pipe(&read, &snapshot))), direct);
    let original = decode(&snapshot);
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/through", json!(1)),
        ("/references/through", json!(0)),
        ("/references/batch/summary/declared", json!(5)),
        ("/targets/2/position/ordinal", json!(16)),
        ("/targets/2/observation/capture", json!(2)),
        ("/targets/2/observation/ordinal", json!(16)),
        ("/query/times/effective_ns", json!(1)),
    ] {
        let mut tampered = original.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Snapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut tampered = original.clone();
    tampered["targets"].as_array_mut().unwrap().remove(1);
    assert!(Snapshot::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    let mut tampered = original;
    tampered["targets"][0]["path"] = json!("CANARY");
    let refused = pipe(&read, &serde_json::to_vec(&tampered).unwrap());
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        refused.stdout.is_empty() && !String::from_utf8_lossy(&refused.stderr).contains("CANARY")
    );
    let mut oversized = snapshot;
    oversized.resize(MAX_BYTES + 1, b' ');
    assert!(Snapshot::decode(&oversized).is_none());

    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "scope",
        later,
        "--",
        "occ.00017",
        "later-observation",
        last,
    ]);
    let updated = decode(&run(&[]));
    assert_eq!(updated["result"]["through"], 3);
    assert_eq!(updated["result"]["referenced_observed_after_known_at"], 1);
    assert_eq!(updated["result"]["workloads"], json!([7]));
    assert_eq!(
        accepted(transfer(&[&["--through", "2"], &selection[..]].concat())),
        evidence
    );
    assert_eq!(
        decode(&run(&["--through", "2", "--references-through", "1"])),
        direct
    );
    let known = decode(&run(&["--known-at", later]));
    assert_eq!(known["result"]["workloads"], json!([7, 8]));
    let empty = decode(&run(&["--references-through", "0"]));
    assert_eq!(
        empty["result"]["reference_coverage"],
        json!({"receipt":null,"declared":0})
    );
    assert_eq!(empty["result"]["workloads"], json!([]));
}

#[test]
fn traces_verified_occurrence_workloads_without_an_identity() {
    use ds_domain::{formats::occurrence_review::Page, graph::timestamp};
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let copied = fixture.0.join("copy");
    let root = fixture.0.join("scope");
    for path in [&db, &copied, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let paths = ["a-CANARY", "b-CANARY", "c-CANARY"].map(|name| root.join(name));
    for (path, content) in paths.iter().zip([
        br#"{"token":"value-CANARY"}"#.as_slice(),
        br#"{"password":"fixture-CANARY"}"#,
        br#"{"mode":"fixture-CANARY"}"#,
    ]) {
        fs::write(path, content).unwrap();
    }
    for index in 0..15 {
        fs::File::create_new(root.join(format!("pending-{index:02}"))).unwrap();
    }
    let [db, keys, root, copied] = [&db, &keys, &root, &copied].map(|path| path.to_str().unwrap());
    let [a, b, c] = paths.each_ref().map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let scope = [db, keys, domain, "scope"];
    let review = [&["review-occurrence-formats"][..], &scope].concat();
    let pipe = |args: &[&str], data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(data).unwrap();
        child.wait_with_output().unwrap()
    };
    let accepted = |out: std::process::Output| {
        assert!(out.status.success(), "{out:?}");
        assert!(out.stderr.is_empty());
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        out.stdout
    };
    let decode = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
    let read = |flags: &[&str]| accepted(cli(&[&review[..], flags].concat()));
    let summary = query(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "scope",
        "--",
        root,
    ]);
    assert_eq!(summary["unprofiled_candidates"], 18);
    let before_observation = "2099-06-01T00:00:00Z";
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    let learned_later = "2099-06-04T00:00:00Z";
    let ns = |at| timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "scope",
        observed,
        "--",
        "occ.00000",
        "asset-input",
        a,
        "occ.00001",
        "second-input",
        b,
        "occ.00002",
        "ordinary-input",
        c,
    ]);

    let frozen = read(&["--with-references"]);
    assert_eq!(decode(&frozen)["workload_references"]["through"], 0);
    let reference = |workload, occurrence, known, since, until| {
        let mut value = json!({
            "workload":workload,"occurrence":occurrence,"observed_ns":ns(known),"valid_from_ns":ns(since)
        });
        if let Some(until) = until {
            value["valid_to_ns"] = json!(ns(until));
        }
        value
    };
    let records = [
        reference(10, 0, before_observation, before_observation, None),
        reference(10, 1, before_observation, before_observation, None),
        reference(
            20,
            0,
            before_observation,
            before_observation,
            Some(effective),
        ),
        reference(30, 0, before_observation, learned_later, None),
        reference(40, 0, learned_later, before_observation, None),
        reference(99, 2, before_observation, before_observation, None),
        reference(98, 16, before_observation, before_observation, None),
    ];
    let attachment = accepted(pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&records).unwrap(),
    ));
    accepted(pipe(&[&["put-lineage"][..], &scope].concat(), &attachment));
    assert_eq!(
        frozen,
        read(&["--through", "3", "--references-through", "0"])
    );
    let flags = [
        "--assess",
        "credential-value-literal",
        "--through",
        "3",
        "--references-through",
        "1",
    ];
    let current = read(&flags);
    let page = decode(&current);
    assert_eq!(page["schema_version"], 4);
    assert_eq!(
        page["workload_references"]["batch"]["summary"],
        json!({"receipt":1,"declared":7})
    );
    assert_eq!(
        page["workload_references"]["batch"]["items"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    assert!(page["capture_assessment"].is_object());
    assert_eq!(page["window"]["next_after"], 15);
    let tail = decode(&read(&[&flags[..], &["--after", "15"]].concat()));
    assert_eq!(
        tail["workload_references"]["batch"]["items"],
        json!([records[6]])
    );
    let unpinned = cli(&[
        &review[..],
        &["--through", "3", "--after", "15", "--with-references"],
    ]
    .concat());
    assert_eq!(unpinned.status.code(), Some(1));
    assert!(unpinned.stdout.is_empty());

    let command = [
        "from-occurrence-format-review",
        "impact",
        "credential-value-literal",
        "--as-of",
        effective,
    ];
    let report = decode(&accepted(pipe(&command, &current)));
    let result = &report["result"];
    assert_eq!(result["workloads"], json!([10]));
    assert_eq!(result["page_unobserved"], 13);
    assert_eq!(result["occurrences"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["occurrences"][0]["position"]["profile"],
        "unprofiled-file"
    );
    assert_eq!(
        result["occurrences"][0]["references"],
        json!({
            "active":[records[0]],"not_yet_effective":1,"ended":1
        })
    );
    assert_eq!(
        result["occurrences"][1]["references"]["active"],
        json!([records[1]])
    );
    assert_eq!(result["absence_is_not_proof"], true);
    let later = decode(&accepted(pipe(
        &[&command[..], &["--known-at", learned_later]].concat(),
        &current,
    )));
    assert_eq!(later["result"]["workloads"], json!([10, 40]));
    let earlier = decode(&accepted(pipe(
        &[&command[..], &["--known-at", before_observation]].concat(),
        &current,
    )));
    assert_eq!(earlier["result"]["page_observed_after_known_at"], 3);
    assert_eq!(earlier["result"]["occurrences"], json!([]));
    assert_eq!(earlier["result"]["workloads"], json!([]));
    let decision = query(&[
        "identity-at",
        db,
        keys,
        domain,
        "scope",
        "occ.00000",
        effective,
    ]);
    assert!(decision["result"]["declaration"].is_null());

    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/workload_references/through", json!(0)),
        ("/workload_references/batch/items/0/occurrence", json!(16)),
        ("/workload_references/batch/items/0/observed_ns", json!(1)),
        ("/workload_references/batch/items/0", json!([10, 0, 1, 1])),
    ] {
        let mut tampered = page.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut tampered = page;
    tampered["workload_references"]["batch"]["items"][0]["path"] = json!("CANARY");
    let blocked = pipe(&command, &serde_json::to_vec(&tampered).unwrap());
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        blocked.stdout.is_empty() && !String::from_utf8_lossy(&blocked.stderr).contains("CANARY")
    );
    let bare = read(&["--through", "3"]);
    assert_eq!(pipe(&command, &bare).status.code(), Some(1));
    query(&["copy", db, keys, domain, copied, keys]);
    let copied = accepted(cli(&[
        &["review-occurrence-formats", copied, keys, domain, "scope"],
        &flags[..],
    ]
    .concat()));
    assert_eq!(copied, current);
}

#[test]
fn reviews_occurrence_format_coverage_and_replays_a_pinned_search() {
    use ds_domain::formats::{occurrence_review::Page, MAX_FORMAT_INPUT_BYTES};
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("scope");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let mut files = Vec::new();
    for index in 0..22 {
        let path = format!("{root}/{index:02}-CANARY");
        let large = [b'x'; MAX_FORMAT_INPUT_BYTES + 1];
        match index {
            1 => fs::write(&path, b"SQLite format 3\0").unwrap(),
            2 => fs::write(&path, br#"{"enabled":true}"#).unwrap(),
            19 => fs::write(&path, large).unwrap(),
            21 => fs::hard_link(&files[20], &path).unwrap(),
            _ => fs::write(&path, br#"{"token":"value-CANARY"}"#).unwrap(),
        }
        files.push(path);
    }
    symlink("missing", format!("{root}/ignored-CANARY")).unwrap();
    let domain = "domain.synthetic";
    let captured = cli(&[
        "scan",
        "--summary",
        "--profile-registry",
        "4",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "inventory",
        "--",
        root,
    ]);
    assert_eq!(captured.status.code(), Some(2), "{captured:?}");
    let summary: Value = serde_json::from_slice(&captured.stdout).unwrap();
    assert_eq!(summary["unprofiled_candidates"], 22);
    let observe = |indices: &[usize], prefix: &str| {
        let ids: Vec<_> = indices
            .iter()
            .map(|index| (format!("occ.{index:05}"), format!("{prefix}-{index:02}")))
            .collect();
        let mut args = vec![
            "observe-occurrence-formats",
            db,
            keys,
            domain,
            "inventory",
            "2099-06-01T00:00:00Z",
            "--",
        ];
        for (&index, (occurrence, run)) in indices.iter().zip(&ids) {
            args.extend([occurrence, run, &files[index]].map(String::as_str));
        }
        query(&args)
    };
    let review = |flags: &[&str]| {
        let mut args = vec!["review-occurrence-formats", db, keys, domain, "inventory"];
        args.extend_from_slice(flags);
        cli(&args)
    };
    let pipe_query = |input: &[u8], query: &[&str]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .arg("from-occurrence-format-review")
            .args(query)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    let pipe = |input: &[u8], label: &str| pipe_query(input, &["credential-coverage", label]);
    let assess = |input: &[u8]| -> Value {
        let out = pipe(input, "potential-credential-field");
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("first-report"));
        let value: Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["result"]["absence_is_not_proof"], true);
        value["result"].clone()
    };
    let decode = |out: std::process::Output| -> Value {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        assert!(Page::decode(&out.stdout).is_some());
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for forbidden in [
            root,
            "CANARY",
            "format_run",
            "first-report",
            "size_bytes",
            "object_tag",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        serde_json::from_slice(&out.stdout).unwrap()
    };
    observe(&[18, 0], "first-report");
    let frozen_initial = review(&[]);
    let initial = decode(frozen_initial.clone());
    assert_eq!(
        initial["coverage"],
        json!({
            "observed":2,"awaiting_observation":17,"above_read_limit":1,"untracked":2
        })
    );
    assert_eq!(initial["capture"]["complete"], false);
    assert_eq!(initial["window"]["through"], 2);
    assert_eq!(initial["window"]["next_after"], 15);
    let gap = review(&["--read-gap", "above-read-limit", "--through", "2"]);
    let selected_gap = decode(gap.clone());
    assert_eq!(selected_gap["schema_version"], 8);
    assert_eq!(
        selected_gap["items"][0]["observation"]["status"],
        "above_read_limit"
    );
    let read_gaps = pipe_query(&gap.stdout, &["read-gaps"]);
    assert!(read_gaps.status.success(), "{read_gaps:?}");
    let read_gaps: Value = serde_json::from_slice(&read_gaps.stdout).unwrap();
    assert_eq!(read_gaps["result"]["matching_occurrences"], 1);
    assert_eq!(read_gaps["result"]["items"][0]["gap"], "above_read_limit");
    let profile = review(&["--pending", "--profile", "unprofiled-file"]);
    let profile_page = decode(profile.clone());
    assert_eq!(profile_page["schema_version"], 5);
    assert_eq!(profile_page["profile_coverage"], initial["coverage"]);
    assert_eq!(profile_page["items"].as_array().unwrap().len(), 16);
    let cursor = profile_page["window"]["next_after"]
        .as_u64()
        .unwrap()
        .to_string();
    let tail = decode(review(&[
        "--profile",
        "unprofiled-file",
        "--pending",
        "--through",
        "2",
        "--after",
        &cursor,
    ]));
    assert_eq!(tail["items"].as_array().unwrap().len(), 1);
    assert_eq!(tail["profile_coverage"], profile_page["profile_coverage"]);
    assert_eq!(
        assess(&profile.stdout)["profile_coverage"],
        profile_page["profile_coverage"]
    );
    let unmatched = decode(review(&["--profile", "dotenv"]));
    assert!(unmatched["items"].as_array().unwrap().is_empty());
    assert_eq!(
        unmatched["profile_coverage"],
        json!({
            "observed":0,"awaiting_observation":0,"above_read_limit":0,"untracked":0
        })
    );
    assert_eq!(
        initial["items"][0]["position"]["profile"],
        "unprofiled-file"
    );
    assert_eq!(initial["items"][0]["observation"]["sequence"], 2);
    assert_eq!(
        initial["items"][1]["observation"]["status"],
        "awaiting_observation"
    );
    let first_assessment = assess(&frozen_initial.stdout);
    assert_eq!(
        first_assessment["page_counts"],
        json!({"observed":1,"no_match":0,"unassessed":15})
    );
    assert_eq!(first_assessment["capture_coverage"], initial["coverage"]);
    assert_eq!(first_assessment["occurrences"][0]["status"], "observed");
    assert_eq!(
        first_assessment["occurrences"][1]["reason"],
        "awaiting_observation"
    );
    let rule = ["--assess", "potential-credential-field"];
    let frozen_capture = review(&rule);
    let assessed_capture = decode(frozen_capture.clone());
    assert_eq!(assessed_capture["schema_version"], 3);
    assert_eq!(assessed_capture["items"], initial["items"]);
    assert_eq!(
        assessed_capture["capture_assessment"],
        json!({
            "label":"potential-credential-field",
            "counts":{"observed":2,"no_match":0,"unassessed":20},
            "unassessed_reasons":[
                {"reason":"awaiting_observation","count":17},
                {"reason":"above_read_limit","count":1},
                {"reason":"file_version_unavailable","count":2}
            ]
        })
    );
    assert_eq!(
        assess(&frozen_capture.stdout)["capture_assessment"],
        assessed_capture["capture_assessment"]
    );
    let survey = review(&["--assess-all", "--profile", "unprofiled-file", "--pending"]);
    let survey_page = decode(survey.clone());
    assert_eq!(survey_page["schema_version"], 7);
    let overall = &survey_page["credential_survey"]["capture"];
    assert_eq!(overall[0], assessed_capture["capture_assessment"]);
    assert_eq!(survey_page["credential_survey"]["profile"], *overall);
    let rules = ds_domain::formats::FormatEvidence::credential_observations()
        .map(|rule| rule.label())
        .collect::<Vec<_>>();
    for (row, label) in overall.as_array().unwrap().iter().zip(&rules) {
        let single = decode(review(&["--assess", label, "--through", "2"]));
        assert_eq!(*row, single["capture_assessment"]);
    }
    let report = pipe_query(&survey.stdout, &["credential-survey"]);
    assert!(report.status.success(), "{report:?}");
    let exported: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(
        exported["result"]["credential_survey"],
        survey_page["credential_survey"]
    );
    assert_eq!(assess(&survey.stdout)["profile_assessment"], overall[0]);
    let empty = decode(review(&["--assess-all", "--profile", "dotenv"]));
    assert_eq!(empty["credential_survey"]["capture"], *overall);
    let zeros = json!({"observed":0,"no_match":0,"unassessed":0});
    assert_eq!(empty["credential_survey"]["profile"][0]["counts"], zeros);
    let refused = review(&["--assess-all", "--assess", rules[0]]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    for (path, replacement) in [
        ("/schema_version", json!(5)),
        ("/credential_survey/capture/0/label", json!(rules[1])),
        (
            "/credential_survey/profile/0/counts",
            json!({"observed":1,"no_match":1,"unassessed":20}),
        ),
        ("/credential_survey/profile", Value::Null),
    ] {
        let mut tampered = survey_page.clone();
        *tampered.pointer_mut(path).unwrap() = replacement;
        assert!(
            Page::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{path}"
        );
    }
    let another_rule = pipe(
        &frozen_capture.stdout,
        "credential-pattern-uri-user-password",
    );
    assert!(another_rule.status.success(), "{another_rule:?}");
    let another: Value = serde_json::from_slice(&another_rule.stdout).unwrap();
    assert!(another["result"].get("capture_assessment").is_none());
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/capture_assessment", Value::Null),
        ("/capture_assessment/label", json!("json-object")),
        ("/capture_assessment/counts/unassessed", json!(21)),
        ("/capture_assessment/unassessed_reasons/0/count", json!(16)),
        (
            "/capture_assessment/unassessed_reasons/1/reason",
            json!("awaiting_observation"),
        ),
        (
            "/capture_assessment/counts",
            json!({"observed":0,"no_match":2,"unassessed":20}),
        ),
    ] {
        let mut altered = assessed_capture.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    let tail_flags = ["--through", "2", "--after", "15"];
    let frozen_tail = review(&tail_flags);
    let tail = decode(frozen_tail.clone());
    assert_eq!(tail["items"][2]["position"]["ordinal"], 18);
    assert_eq!(
        tail["items"][3]["observation"]["status"],
        "above_read_limit"
    );
    assert_eq!(tail["items"][4]["observation"]["status"], "untracked");
    assert_eq!(tail["window"]["next_after"], Value::Null);
    let tail_assessment = assess(&frozen_tail.stdout);
    assert_eq!(
        tail_assessment["page_counts"],
        json!({"observed":1,"no_match":0,"unassessed":5})
    );
    assert_eq!(
        tail_assessment["occurrences"][3]["reason"],
        "above_read_limit"
    );
    assert_eq!(
        tail_assessment["occurrences"][4]["reason"],
        "file_version_unavailable"
    );
    let pending = decode(review(&["--pending"]));
    assert_eq!(pending["items"].as_array().unwrap().len(), 16);
    assert_eq!(pending["window"]["next_after"], 16);
    let label = ["--evidence", "json-object"];
    let matches = decode(review(&label));
    assert_eq!(matches["items"].as_array().unwrap().len(), 2);
    assert_eq!(matches["items"][1]["position"]["ordinal"], 18);
    let counted = review(&[
        "--count-matches",
        "--evidence",
        "json-object",
        "--profile",
        "unprofiled-file",
        "--through",
        "2",
        "--after",
        "0",
    ]);
    let counted_page = decode(counted.clone());
    assert_eq!(counted_page["schema_version"], 9);
    let counts = json!({"occurrences":2,"prefixes":0,"before_page":1});
    assert_eq!(counted_page["evidence_matches"], counts);
    assert_eq!(
        counted_page["items"].as_array().unwrap().as_slice(),
        &matches["items"].as_array().unwrap()[1..]
    );
    let report = pipe_query(&counted.stdout, &["evidence-matches"]);
    assert!(report.status.success(), "{report:?}");
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["result"]["evidence_matches"], counts);
    for (field, invalid) in [
        ("/coverage/untracked", json!(3)),
        ("/window/next_after", json!(14)),
        ("/items/0/position/ordinal", json!(5)),
        ("/items/0/observation/sample/position", json!(1)),
        (
            "/items/0/observation/sample/observed_at",
            json!("2000-01-01T00:00:00Z"),
        ),
    ] {
        let mut altered = initial.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut altered = matches.clone();
    altered["window"]["filter"]["label"] = json!("sqlite-header");
    assert!(Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
    for (input, label) in [
        (
            serde_json::to_vec(&altered).unwrap(),
            "potential-credential-field",
        ),
        (frozen_initial.stdout.clone(), "json-object"),
    ] {
        let refused = pipe(&input, label);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    altered["window"]["filter"]["label"] = json!("synthetic-private-label");
    assert!(Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none());
    for flags in [
        &["--after", "15"][..],
        &["--through", "3"],
        &["--count-matches", "--pending"],
        &["--pending", "--evidence", "json-object"],
        &["--evidence", "unknown-label"],
        &["--assess", "json-object"],
        &[
            "--assess",
            "potential-credential-field",
            "--assess",
            "potential-credential-field",
        ],
    ] {
        let out = review(flags);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    let new: Vec<_> = (0..18).collect();
    observe(&new, "new-report");
    assert_eq!(review(&tail_flags).stdout, frozen_tail.stdout);
    assert_eq!(
        review(&[rule.as_slice(), &["--through", "2"]].concat()).stdout,
        frozen_capture.stdout
    );
    let assessed_tail = decode(review(&[rule.as_slice(), &tail_flags].concat()));
    assert_eq!(assessed_tail["items"], tail["items"]);
    assert_eq!(
        assessed_tail["capture_assessment"],
        assessed_capture["capture_assessment"]
    );
    assert_eq!(
        assess(&review(&["--through", "2"]).stdout),
        first_assessment
    );
    let current_assessment = assess(&review(&[]).stdout);
    assert_eq!(
        current_assessment["page_counts"],
        json!({"observed":14,"no_match":1,"unassessed":1})
    );
    assert_eq!(
        current_assessment["occurrences"][1]["reason"],
        "unsupported_format"
    );
    assert_eq!(current_assessment["occurrences"][2]["status"], "no_match");
    let empty_capture = review(&[rule.as_slice(), &["--pending"]].concat());
    let empty = decode(empty_capture.clone());
    assert_eq!(empty["window"]["through"], 20);
    assert_eq!(empty["items"], json!([]));
    assert_eq!(
        empty["capture_assessment"],
        json!({
            "label":"potential-credential-field",
            "counts":{"observed":17,"no_match":1,"unassessed":4},
            "unassessed_reasons":[
                {"reason":"unsupported_format","count":1},
                {"reason":"above_read_limit","count":1},
                {"reason":"file_version_unavailable","count":2}
            ]
        })
    );
    let empty_assessment = assess(&empty_capture.stdout);
    assert_eq!(
        empty_assessment["page_counts"],
        json!({"observed":0,"no_match":0,"unassessed":0})
    );
    assert_eq!(
        empty_assessment["capture_assessment"],
        empty["capture_assessment"]
    );
    let current = decode(review(&label));
    assert_eq!(current["coverage"]["observed"], 19);
    assert_eq!(current["coverage"]["awaiting_observation"], 0);
    assert_eq!(current["items"][0]["observation"]["sequence"], 3);
    assert_eq!(current["items"][1]["position"]["ordinal"], 2);
    assert_eq!(current["window"]["next_after"], 16);
    let current_tail = decode(review(&[
        "--evidence",
        "json-object",
        "--through",
        "20",
        "--after",
        "16",
    ]));
    assert_eq!(current_tail["items"][0]["position"]["ordinal"], 17);
    assert_eq!(current_tail["items"][1]["position"]["ordinal"], 18);
    assert_eq!(current_tail["window"]["next_after"], Value::Null);
    query(&["verify", db, keys, domain]);
}

#[test]
fn reacquires_pending_occurrences_from_exact_roots_without_exporting_paths() {
    use serde_json::{json, Value};
    use std::{
        ffi::OsString,
        os::unix::{ffi::OsStringExt, fs::DirBuilderExt},
    };

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let left = fixture.0.join("first-scope");
    let right = fixture.0.join("second-scope");
    for path in [&db, &left, &right] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let first = left.join("00-CANARY");
    let edited = left.join("01-CANARY");
    let moved = left.join("02-CANARY");
    let non_utf8 = right.join(OsString::from_vec(b"00-CANARY-\xff".to_vec()));
    let earlier = right.join("01-CANARY.env");
    for path in [&first, &edited, &moved, &earlier] {
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    fs::write(non_utf8, b"SQLite format 3\0").unwrap();
    let [db, keys, left_path, right_path, previous] =
        [&db, &keys, &left, &right, &earlier].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let observed = "2099-06-01T00:00:00Z";
    let capture = query(&[
        "scan",
        "--summary",
        "--profile-registry",
        "4",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "inventory",
        "--",
        right_path,
        left_path,
    ]);
    assert_eq!(capture["unique_candidates"], 5);
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "inventory",
        observed,
        "--",
        "occ.00004",
        "before-planning",
        previous,
    ]);
    let mtime = fs::metadata(&edited).unwrap().modified().unwrap();
    fs::write(&edited, br#"{"token":"other-CANARY"}"#).unwrap();
    fs::File::open(&edited)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    fs::rename(moved, left.join("moved-CANARY")).unwrap();
    fs::write(left.join("-new-CANARY"), b"new synthetic file").unwrap();
    let evaluate = |flags: &[&str], roots: &[&str]| {
        let mut args = vec![
            "observe-pending-formats",
            db,
            keys,
            domain,
            "inventory",
            observed,
            "planned",
        ];
        args.extend_from_slice(flags);
        args.push("--");
        args.extend_from_slice(roots);
        cli(&args)
    };
    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("path_hex"));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let roots = [left_path, right_path];
    let redirected_location = cli(&[
        "locate-occurrences",
        db,
        keys,
        domain,
        "inventory",
        "occ.00000",
        "--",
        left_path,
        right_path,
    ]);
    assert_eq!(redirected_location.status.code(), Some(1));
    assert!(redirected_location.stdout.is_empty());
    assert_eq!(
        redirected_location.stderr,
        b"{\"error\":\"occurrence_location_refused\"}\n"
    );
    for (flags, targets) in [
        (&[][..], &roots[..1]),
        (&["--no-recursive"][..], &roots[..]),
    ] {
        let out = evaluate(flags, targets);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(out.stdout.is_empty());
    }
    let clipped = decode(evaluate(&["--limit", "1", "--max-entries", "1"], &roots), 2);
    assert_eq!(clipped["metadata_complete"], false);
    assert_eq!(
        clipped["items"],
        json!([{"occurrence":"occ.00000","status":"unresolved","reason":"location_not_observed"}])
    );

    let page = decode(evaluate(&["--limit", "2"], &roots), 2);
    assert_eq!(page["metadata_complete"], true);
    assert_eq!(page["next_after"], 1);
    assert_eq!(
        page["items"],
        json!([
            {"occurrence":"occ.00000","status":"observed","format_run":"planned-00000","sequence":2},
            {"occurrence":"occ.00001","status":"unresolved","reason":"version_mismatch"}
        ])
    );
    let tail = decode(evaluate(&["--limit", "2", "--after", "1"], &roots), 2);
    assert_eq!(tail["next_after"], Value::Null);
    assert_eq!(
        tail["items"],
        json!([
            {"occurrence":"occ.00002","status":"unresolved","reason":"location_not_observed"},
            {"occurrence":"occ.00003","status":"observed","format_run":"planned-00003","sequence":3}
        ])
    );
    for (ordinal, label) in [("occ.00000", "json-object"), ("occ.00003", "sqlite-header")] {
        let page = query(&[
            "list-occurrence-formats",
            db,
            keys,
            domain,
            "inventory",
            ordinal,
        ]);
        assert_eq!(page["items"].as_array().unwrap().len(), 1);
        assert_eq!(page["items"][0]["sample"]["observations"][0], label);
    }
    let remaining = decode(evaluate(&[], &roots), 2);
    assert_eq!(
        remaining["items"],
        json!([
            {"occurrence":"occ.00001","status":"unresolved","reason":"version_mismatch"},
            {"occurrence":"occ.00002","status":"unresolved","reason":"location_not_observed"}
        ])
    );
    let all = decode(evaluate(&["--all", "--after", "0"], &roots), 2);
    assert_eq!(all["items"], remaining["items"]);
    assert_eq!(all["resume_after"], 0);
    let finished = decode(evaluate(&["--after", "4"], &roots), 0);
    assert_eq!(
        finished,
        json!({"metadata_complete":null,"items":[],"next_after":null})
    );
    query(&["verify", db, keys, domain]);
}

#[test]
fn pending_capture_commits_and_resumes_independent_batches() {
    use ds_domain::formats::{Format, FormatSnapshot};
    use serde_json::Value;
    use std::{
        io::Write,
        os::unix::{fs::DirBuilderExt, process::CommandExt},
        process::Stdio,
        time::{Duration, Instant},
    };

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("scope");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    for ordinal in 0..96 {
        fs::write(
            root.join(format!("{ordinal:02}-CANARY")),
            br#"{"token":"value-CANARY"}"#,
        )
        .unwrap();
    }
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let observed = "2099-06-01T00:00:00Z";
    let capture = |scan| {
        let report = query(&[
            "scan",
            "--summary",
            "--profile-registry",
            "4",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            scan,
            "--",
            root,
        ]);
        assert_eq!(report["unprofiled_candidates"], 96);
    };
    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("CANARY"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("path_hex"));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let run = |scan, prefix, flags: &[&str]| {
        let mut args = vec![
            "observe-pending-formats",
            db,
            keys,
            domain,
            scan,
            observed,
            prefix,
            "--all",
        ];
        args.extend_from_slice(flags);
        args.extend(["--", root]);
        cli(&args)
    };
    capture("inventory");
    let existing = FormatSnapshot::new(observed, vec![(Format::OtherText, false)]).unwrap();
    let mut store = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["put-format", db, keys, domain, "series-00020"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    store
        .stdin
        .take()
        .unwrap()
        .write_all(&existing.encode().unwrap())
        .unwrap();
    assert!(store.wait_with_output().unwrap().status.success());

    let failed = decode(run("inventory", "series", &["--limit", "16"]), 2);
    assert_eq!(failed["status"], "batch_refused");
    assert_eq!(failed["processed_batches"], 1);
    assert_eq!(failed["resume_after"], 15);
    assert_eq!(failed["items"].as_array().unwrap().len(), 16);
    assert_eq!(failed["items"][15]["format_run"], "series-00015");
    assert!(!cli(&["get-format", db, keys, domain, "series-00016"])
        .status
        .success());
    let unchanged = cli(&["get-format", db, keys, domain, "series-00020"]);
    assert_eq!(FormatSnapshot::decode(&unchanged.stdout).unwrap(), existing);
    let resumed = decode(
        run("inventory", "retry", &["--limit", "16", "--after", "15"]),
        0,
    );
    assert_eq!(resumed["status"], "completed");
    assert_eq!(resumed["processed_batches"], 5);
    assert_eq!(resumed["resume_after"], Value::Null);
    assert_eq!(resumed["items"].as_array().unwrap().len(), 80);
    assert_eq!(resumed["items"][0]["sequence"], 17);
    assert_eq!(resumed["items"][79]["format_run"], "retry-00095");
    let no_work = decode(run("inventory", "retry", &[]), 0);
    assert_eq!(no_work["processed_batches"], 0);
    assert_eq!(no_work["metadata_complete"], Value::Null);

    for (scan, prefix, integrated) in [
        ("interruptible", "interrupted", false),
        ("new-capture", "new-interrupted", true),
    ] {
        let args = if integrated {
            vec!["capture-formats", db, keys, domain, scan, prefix]
        } else {
            capture(scan);
            vec![
                "observe-pending-formats",
                db,
                keys,
                domain,
                scan,
                observed,
                prefix,
                "--all",
            ]
        };
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .process_group(0)
            .args(&args)
            .args(["--limit", "1", "--", root])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let first = format!("{prefix}-00000");
        let started = Instant::now();
        loop {
            if cli(&["get-format", db, keys, domain, &first])
                .status
                .success()
            {
                break;
            }
            if started.elapsed() > Duration::from_secs(12) || child.try_wait().unwrap().is_some() {
                let _ = child.kill();
                let out = child.wait_with_output().unwrap();
                panic!("first synthetic batch did not commit: {out:?}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: signal only the isolated process group created for this synthetic command.
        assert_eq!(
            unsafe { libc::kill(-i32::try_from(child.id()).unwrap(), libc::SIGINT) },
            0
        );
        let receipt = decode(child.wait_with_output().unwrap(), 2);
        let cancelled = if integrated {
            assert_eq!(receipt["capture"]["reused"], false);
            assert_eq!(receipt["capture"]["coverage"]["unique_candidates"], 96);
            &receipt["observation"]
        } else {
            &receipt
        };
        assert_eq!(cancelled["status"], "cancelled");
        let stopped = cancelled["resume_after"].as_u64().unwrap();
        assert!(stopped < 95);
        assert_eq!(cancelled["processed_batches"], stopped + 1);
        let mut resume = args;
        let cursor = stopped.to_string();
        resume.extend(["--after", &cursor, "--", root]);
        let receipt = decode(cli(&resume), 0);
        let remaining = if integrated {
            assert_eq!(receipt["capture"]["reused"], true);
            &receipt["observation"]
        } else {
            &receipt
        };
        assert_eq!(remaining["status"], "completed");
        assert_eq!(
            remaining["items"].as_array().unwrap().len() as u64,
            95 - stopped
        );
        assert_eq!(
            remaining["items"][0]["occurrence"],
            format!("occ.{:05}", stopped + 1)
        );
    }
    query(&["verify", db, keys, domain]);
}

#[test]
fn capture_formats_saves_the_original_scope_and_resumes_after_a_refused_batch() {
    use ds_domain::formats::{Format, FormatSnapshot};
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    let other_path = fixture.0.join("other-scope");
    for path in [&db_path, &root_path, &other_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, root, other] =
        [&db_path, &keys_path, &root_path, &other_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let run = |scan, prefix, flags: &[&str], target| {
        let mut args = vec!["capture-formats", db, keys, domain, scan, prefix];
        args.extend_from_slice(flags);
        args.extend(["--", target]);
        cli(&args)
    };
    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        serde_json::from_str(text).unwrap()
    };
    assert!(!run("fresh", "first", &["--after", "0"], root)
        .status
        .success());
    assert!(!db_path.join("catalog.sqlite").exists());
    fs::write(root_path.join("10-CANARY"), br#"{"token":"value-CANARY"}"#).unwrap();
    let first = decode(run("fresh", "first", &[], root), 0);
    assert_eq!(first["capture"]["reused"], false);
    assert_eq!(
        first["capture"]["coverage"]["profile_registry_version"],
        ds_domain::DEFAULT_PROFILE_REGISTRY_VERSION
    );
    assert_eq!(first["capture"]["coverage"]["unprofiled_candidates"], 1);
    assert_eq!(
        first["observation"]["items"][0]["format_run"],
        "first-00000"
    );
    let saved = cli(&["get-format", db, keys, domain, "first-00000"]);
    assert!(saved.status.success());
    assert!(FormatSnapshot::decode(&saved.stdout).is_some());
    let review = query(&[
        "review-occurrence-formats",
        db,
        keys,
        domain,
        "fresh",
        "--evidence",
        "json-object",
    ]);
    assert_eq!(review["items"].as_array().unwrap().len(), 1);

    for name in ["20-CANARY", "30-CANARY", "40-CANARY"] {
        fs::write(root_path.join(name), br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let existing =
        FormatSnapshot::new("2099-06-01T00:00:00Z", vec![(Format::OtherText, false)]).unwrap();
    let mut store = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .args(["put-format", db, keys, domain, "series-00002"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    store
        .stdin
        .take()
        .unwrap()
        .write_all(&existing.encode().unwrap())
        .unwrap();
    assert!(store.wait_with_output().unwrap().status.success());

    let failed = decode(run("inventory", "series", &["--limit", "2"], root), 2);
    assert_eq!(failed["capture"]["reused"], false);
    assert_eq!(failed["capture"]["coverage"]["unique_candidates"], 4);
    assert_eq!(failed["observation"]["status"], "batch_refused");
    assert_eq!(failed["observation"]["processed_batches"], 1);
    assert_eq!(failed["observation"]["resume_after"], 1);
    assert!(!cli(&["get-format", db, keys, domain, "series-00003"])
        .status
        .success());
    for (flags, target) in [
        (&[][..], other),
        (&["--no-recursive"][..], root),
        (&["--profile-registry", "3"][..], root),
    ] {
        let refused = run("inventory", "retry", flags, target);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    fs::write(
        root_path.join("00-NEW-CANARY"),
        br#"{"token":"value-CANARY"}"#,
    )
    .unwrap();
    let resumed = decode(run("inventory", "retry", &["--after", "1"], root), 0);
    assert_eq!(resumed["capture"]["reused"], true);
    assert_eq!(
        resumed["capture"]["coverage"],
        failed["capture"]["coverage"]
    );
    assert_eq!(resumed["observation"]["status"], "completed");
    let items = resumed["observation"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["format_run"], "retry-00002");
    assert_eq!(items[1]["format_run"], "retry-00003");
    let no_work = decode(run("inventory", "retry", &[], root), 0);
    assert_eq!(no_work["observation"]["items"], json!([]));
    assert_eq!(no_work["observation"]["metadata_complete"], Value::Null);
    let unchanged = cli(&["get-format", db, keys, domain, "series-00002"]);
    assert_eq!(FormatSnapshot::decode(&unchanged.stdout).unwrap(), existing);

    fs::write(root_path.join(".env"), b"TOKEN=value-CANARY\n").unwrap();
    let filtered = decode(
        run("filtered", "dotenv-only", &["--profile", "dotenv"], root),
        0,
    );
    assert_eq!(filtered["capture"]["coverage"]["unique_candidates"], 6);
    assert_eq!(filtered["observation"]["profile"], "dotenv");
    assert_eq!(
        filtered["observation"]["items"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        filtered["observation"]["items"][0]["format_run"],
        "dotenv-only-00000"
    );

    let page = |after: Option<&str>| {
        let mut args = vec![
            "observe-pending-formats",
            db,
            keys,
            domain,
            "filtered",
            "2099-06-02T00:00:00Z",
            "without-name",
            "--profile",
            "unprofiled-file",
            "--limit",
            "1",
        ];
        if let Some(after) = after {
            args.extend(["--after", after]);
        }
        args.extend(["--", root]);
        decode(cli(&args), 0)
    };
    let first = page(None);
    assert_eq!(first["profile"], "unprofiled-file");
    assert_eq!(first["items"][0]["format_run"], "without-name-00001");
    assert_eq!(first["next_after"], 1);
    let second = page(Some("1"));
    assert_eq!(second["items"][0]["format_run"], "without-name-00002");
    assert_eq!(second["next_after"], 2);
    query(&["verify", db, keys, domain]);
}

#[test]
fn partition_formats_resume_the_exact_capture_and_report_declared_impact() {
    use ds_domain::graph::timestamp;
    use serde_json::{json, Value};
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

    let f = Fixture::new();
    let keys = f.keys();
    let db = f.0.join("catalog");
    let root = f.0.join("partition-CANARY");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    fs::create_dir(&root).unwrap();
    let first = root.join("a-CANARY");
    let second = root.join("b-CANARY");
    for path in [&first, &second] {
        fs::write(path, br#"{"token":"value-CANARY"}"#).unwrap();
    }
    let [db, keys, root_str] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let plan = query(&["scan-partitions", "--", root_str]);
    let recipe = plan["partitions"][0].to_string();
    let domain = "domain.synthetic";
    let archive = |run_id| {
        query(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            run_id,
            "--partition-json",
            &recipe,
        ])
    };
    let original = archive("partition");
    assert_eq!(original["unique_candidates"], 2);
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    let refused = cli(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "partition",
        observed,
        "wrong-scope",
        "--no-recursive",
        "--",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    let first_batch = query(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "partition",
        observed,
        "first",
        "--limit",
        "1",
        "--partition-json",
        &recipe,
    ]);
    assert_eq!(first_batch["items"][0]["format_run"], "first-00000");
    assert_eq!(first_batch["next_after"], 0);
    let resumed = query(&[
        "capture-formats",
        db,
        keys,
        domain,
        "partition",
        "second",
        "--after",
        "0",
        "--partition-json",
        &recipe,
    ]);
    assert_eq!(resumed["capture"]["coverage"], original);
    assert_eq!(resumed["capture"]["reused"], true);
    assert_eq!(
        resumed["observation"]["items"][0]["format_run"],
        "second-00001"
    );

    let pipe = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = serde_json::to_vec(&json!([
        {"workload":19,"occurrence":1,"observed_ns":ns,"valid_from_ns":ns}
    ]))
    .unwrap();
    let lineage = pipe(
        &["lineage-snapshot", db, keys, domain, "partition"],
        &declarations,
    );
    pipe(&["put-lineage", db, keys, domain, "partition"], &lineage);
    let impact = query(&[
        "capture-format-impact",
        db,
        keys,
        domain,
        "partition",
        "credential-value-literal",
        "--as-of",
        effective,
    ]);
    assert_eq!(impact["result"]["workloads"], json!([19]));
    assert_eq!(impact["result"]["referenced_occurrences"], 1);
    assert_eq!(impact["result"]["referenced_unobserved"], 0);
    assert!(!impact.to_string().contains("CANARY"));
    assert!(!impact.to_string().contains("path_hex"));

    archive("before-change");
    fs::remove_file(&first).unwrap();
    fs::create_dir(&first).unwrap();
    fs::write(first.join("not-selected.env"), b"TOKEN=synthetic-CANARY\n").unwrap();
    let changed = cli(&[
        "observe-pending-formats",
        db,
        keys,
        domain,
        "before-change",
        observed,
        "changed",
        "--all",
        "--partition-json",
        &recipe,
    ]);
    assert_eq!(changed.status.code(), Some(2));
    let changed: Value = serde_json::from_slice(&changed.stdout).unwrap();
    assert_eq!(changed["metadata_complete"], false);
    assert_eq!(
        changed["items"][0],
        json!({"occurrence":"occ.00000","status":"unresolved","reason":"location_not_observed"})
    );
    assert_eq!(changed["items"][1]["format_run"], "changed-00001");
    let fresh = cli(&[
        "capture-formats",
        db,
        keys,
        domain,
        "after-change",
        "fresh",
        "--partition-json",
        &recipe,
    ]);
    assert_eq!(fresh.status.code(), Some(2));
    let fresh: Value = serde_json::from_slice(&fresh.stdout).unwrap();
    assert_eq!(fresh["capture"]["reused"], false);
    assert_eq!(fresh["capture"]["coverage"]["unique_candidates"], 1);
    assert_eq!(fresh["capture"]["coverage"]["skipped"]["depth_limit"], 1);
    assert_eq!(fresh["observation"]["items"][0]["status"], "observed");
    query(&["verify", db, keys, domain]);
}

#[test]
fn capture_impact_set_pins_both_journals_and_keeps_captures_distinct() {
    use ds_domain::graph::timestamp;
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let f = Fixture::new();
    let keys = f.keys();
    let db = f.0.join("catalog");
    let root = f.0.join("partitions");
    fs::DirBuilder::new().mode(0o700).create(&db).unwrap();
    fs::create_dir(&root).unwrap();
    for leaf in ["a", "b", "c"] {
        fs::create_dir(root.join(leaf)).unwrap();
        fs::write(
            root.join(leaf).join("file-CANARY"),
            br#"{"token":"literal-CANARY"}"#,
        )
        .unwrap();
    }
    symlink("file-CANARY", root.join("b/link")).unwrap();
    let plan = query(&["scan-partitions", "--", root.to_str().unwrap()]);
    let partitions = plan["partitions"].as_array().unwrap();
    assert_eq!(partitions.len(), 3);
    let [db, keys] = [&db, &keys].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    for (index, scan) in ["a", "b", "c"].into_iter().enumerate() {
        let output = cli(&[
            "capture-formats",
            db,
            keys,
            domain,
            scan,
            scan,
            "--partition-json",
            &partitions[index].to_string(),
        ]);
        assert_eq!(
            output.status.code(),
            Some(if scan == "b" { 2 } else { 0 }),
            "{output:?}"
        );
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["observation"]["items"][0]["status"], "observed");
    }
    let observed = "2099-06-02T00:00:00Z";
    let effective = "2099-06-03T00:00:00Z";
    let ns = timestamp(observed).unwrap().timestamp_nanos_opt().unwrap();
    let pipe = |args: &[&str], input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let declare = |scan: &str| {
        let declarations =
            json!([{"workload":7,"occurrence":0,"observed_ns":ns,"valid_from_ns":ns}]);
        let lineage = pipe(
            &["lineage-snapshot", db, keys, domain, scan],
            declarations.to_string().as_bytes(),
        );
        pipe(&["put-lineage", db, keys, domain, scan], &lineage);
    };
    declare("a");
    declare("b");
    let command = [
        "capture-format-impact",
        db,
        keys,
        domain,
        "b",
        "json-object",
        "credential-value-literal",
        "--scan",
        "c",
        "--scan",
        "a",
        "--as-of",
        effective,
    ];
    let first = query(&command);
    let result = &first["result"];
    assert_eq!(result["mode"], "capture_format_impact_set");
    assert_eq!(result["through"], 3);
    assert_eq!(result["references_through"], 2);
    assert_eq!(result["complete_captures"], 2);
    assert_eq!(result["partial_captures"], 1);
    assert_eq!(result["captures_without_references"], 1);
    for (index, sequence) in [2, 3, 1].into_iter().enumerate() {
        let capture = &result["captures"][index];
        assert_eq!(capture["capture"]["sequence"], sequence);
        if index == 1 {
            assert_eq!(capture["reference_coverage"]["receipt"], Value::Null);
            assert_eq!(capture["matches"], json!([]));
        } else {
            assert_eq!(capture["workloads"], json!([7]));
            assert_eq!(capture["matches"][0]["workloads"], json!([7]));
            assert_eq!(capture["matches"][0]["observation_sequence"], sequence);
            assert_eq!(capture["matches"][0]["position"]["ordinal"], 0);
        }
    }
    assert!(!first.to_string().contains("CANARY"));
    assert!(!first.to_string().contains("path_hex"));

    declare("c");
    let source = root.join("a/file-CANARY");
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "a",
        "2099-06-04T00:00:00Z",
        "--",
        "occ.00000",
        "later-a",
        source.to_str().unwrap(),
    ]);
    let current = query(&command);
    assert_eq!(current["result"]["through"], 4);
    assert_eq!(current["result"]["references_through"], 3);
    assert_eq!(current["result"]["captures_without_references"], 0);
    assert_eq!(current["result"]["captures"][1]["workloads"], json!([7]));
    assert_eq!(
        current["result"]["captures"][2]["referenced_observed_after_known_at"],
        1
    );
    assert_eq!(current["result"]["captures"][2]["workloads"], json!([]));
    assert_eq!(
        query(
            &[
                &command[..],
                &["--through", "3", "--references-through", "2"]
            ]
            .concat()
        ),
        first
    );

    let export = cli(&[
        &command[..],
        &["--through", "3", "--references-through", "2", "--snapshot"],
    ]
    .concat());
    assert!(
        export.status.success() && export.stderr.is_empty(),
        "{export:?}"
    );
    let replay: Value =
        serde_json::from_slice(&pipe(&["from-capture-format-impact-set"], &export.stdout)).unwrap();
    assert_eq!(replay, first);
    use ds_domain::formats::occurrence_review::capture_impact::set::SnapshotSet;
    let exported: Value = serde_json::from_slice(&export.stdout).unwrap();
    for (field, invalid) in [
        ("/captures/1/through", json!(2)),
        ("/captures/1/references/through", json!(1)),
        (
            "/captures/1/capture/sequence",
            exported["captures"][0]["capture"]["sequence"].clone(),
        ),
        (
            "/captures/2/references/batch/summary/receipt",
            exported["captures"][0]["references"]["batch"]["summary"]["receipt"].clone(),
        ),
        (
            "/captures/2/targets/0/observation/sequence",
            exported["captures"][0]["targets"][0]["observation"]["sequence"].clone(),
        ),
    ] {
        let mut malformed = exported.clone();
        *malformed.pointer_mut(field).unwrap() = invalid;
        assert!(SnapshotSet::decode(&serde_json::to_vec(&malformed).unwrap()).is_none());
    }
    assert!(SnapshotSet::decode(&vec![
        b' ';
        ds_domain::formats::occurrence_review::capture_impact::set::MAX_SNAPSHOT_BYTES
            + 1
    ])
    .is_none());

    for refused in [
        &["--scan", "b"][..],
        &["--scan", "absent"],
        &["--through", "99"],
    ] {
        let output = cli(&[&command[..], refused].concat());
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn observes_bounded_headers_at_the_recorded_file_version() {
    use ds_domain::formats::{occurrence_review::Page, MAX_FORMAT_INPUT_BYTES};
    use serde_json::{json, Value};
    use std::{
        fs::OpenOptions,
        os::unix::fs::{DirBuilderExt, FileExt},
    };

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let vault = root_path.join("a-CANARY");
    let text = root_path.join("b-CANARY");
    let small = root_path.join("c-CANARY");
    let stale = root_path.join("d-CANARY");
    let mut document = br#"{"token":"value-CANARY"}"#.to_vec();
    document.resize(MAX_FORMAT_INPUT_BYTES, b' ');
    fs::write(small, &document).unwrap();
    document.push(b' ');
    fs::write(text, &document).unwrap();
    for (path, header) in [
        (
            &vault,
            &[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5][..],
        ),
        (&stale, &b"SQLite format 3\0"[..]),
    ] {
        fs::write(path, header).unwrap();
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len((MAX_FORMAT_INPUT_BYTES + 32) as u64)
            .unwrap();
    }
    let [db, keys, root, vault, stale] =
        [&db_path, &keys_path, &root_path, &vault, &stale].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let at = "2099-06-01T00:00:00Z";
    let capture = |scan, prefix, flags: &[&str]| {
        let mut args = vec!["capture-formats", db, keys, domain, scan, prefix];
        args.extend_from_slice(flags);
        args.extend(["--", root]);
        cli(&args)
    };
    let decode = |reply: std::process::Output, expected| -> Value {
        assert_eq!(reply.status.code(), Some(expected), "{reply:?}");
        assert!(reply.stderr.is_empty(), "{reply:?}");
        let text = std::str::from_utf8(&reply.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        serde_json::from_str(text).unwrap()
    };
    let observe = |flags: &[&str], rows: &[&str]| {
        let mut args = vec![
            "observe-occurrence-formats",
            db,
            keys,
            domain,
            "without",
            at,
        ];
        args.extend_from_slice(flags);
        args.push("--");
        args.extend_from_slice(rows);
        cli(&args)
    };
    let list = |scan, ordinal| {
        decode(
            cli(&["list-occurrence-formats", db, keys, domain, scan, ordinal]),
            0,
        )
    };
    let without = decode(capture("without", "small", &[]), 0);
    assert_eq!(without["observation"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        without["observation"]["items"][0]["occurrence"],
        "occ.00002"
    );
    let refused = observe(&[], &["occ.00000", "manual-vault", vault]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    decode(
        observe(&["--with-headers"], &["occ.00000", "manual-vault", vault]),
        0,
    );
    let sample = list("without", "occ.00000");
    assert_eq!(
        sample["items"][0]["source_verification"],
        "recorded_file_prefix"
    );
    assert_eq!(
        sample["items"][0]["sample"]["observations"],
        json!(["kdbx-header", "prefix-sample"])
    );

    let integrated = decode(
        capture("with", "mixed", &["--with-headers", "--limit", "2"]),
        0,
    );
    assert_eq!(integrated["observation"]["processed_batches"], 2);
    assert_eq!(
        integrated["observation"]["items"].as_array().unwrap().len(),
        4
    );
    assert_eq!(
        list("with", "occ.00001")["items"][0]["sample"]["observations"],
        json!(["unrecognized-header", "prefix-sample"])
    );
    let full = list("with", "occ.00002");
    assert_eq!(full["items"][0]["sample"]["prefix_only"], false);
    assert_eq!(full["items"][0]["sample"]["observations"][0], "json-object");
    assert!(full["items"][0]["sample"]["observations"]
        .as_array()
        .unwrap()
        .contains(&json!("potential-credential-field")));

    // Change bytes beyond the read window and restore mtime. The captured
    // file version still differs, so no worker can record its prefix.
    let file = OpenOptions::new().write(true).open(stale).unwrap();
    let mtime = file.metadata().unwrap().modified().unwrap();
    file.write_all_at(b"tail-CANARY", (MAX_FORMAT_INPUT_BYTES + 1) as u64)
        .unwrap();
    file.set_modified(mtime).unwrap();
    let refused = observe(&["--with-headers"], &["occ.00003", "stale", stale]);
    assert_eq!(refused.status.code(), Some(1));
    let pending = decode(
        cli(&[
            "observe-pending-formats",
            db,
            keys,
            domain,
            "without",
            at,
            "pending",
            "--all",
            "--with-headers",
            "--",
            root,
        ]),
        2,
    );
    assert_eq!(pending["items"].as_array().unwrap().len(), 2);
    assert_eq!(pending["items"][0]["status"], "observed");
    assert_eq!(
        pending["items"][1],
        json!({"occurrence":"occ.00003","status":"unresolved","reason":"version_mismatch"})
    );
    assert_eq!(list("without", "occ.00003")["items"], json!([]));

    let review = cli(&["review-occurrence-formats", db, keys, domain, "without"]);
    assert!(Page::decode(&review.stdout).is_some());
    let mut page = decode(review, 0);
    assert_eq!(page["coverage"]["observed"], 3);
    assert_eq!(page["coverage"]["above_read_limit"], 1);
    assert_eq!(
        page["items"][0]["observation"]["sample"]["prefix_only"],
        true
    );
    page["schema_version"] = json!(1);
    assert!(Page::decode(&serde_json::to_vec(&page).unwrap()).is_none());
    query(&[
        "assign",
        db,
        keys,
        domain,
        "without",
        "occ.00000",
        "1",
        "0",
        "7",
        "1",
        at,
    ]);
    query(&[
        "declare-identity-format",
        db,
        keys,
        domain,
        "1",
        "0",
        at,
        "manual-vault",
        "0",
    ]);
    let identity = query(&[
        "identity-view",
        db,
        keys,
        domain,
        "7",
        at,
        "--with-format-evidence",
        "find-evidence",
        "kdbx-header",
    ]);
    let evidence = &identity["result"]["declarations"]["occ.1.00000"];
    assert_eq!(evidence["source_verification"], "recorded_file_prefix");
    assert_eq!(evidence["sample"]["prefix_only"], true);
    query(&["verify", db, keys, domain]);
}

#[test]
fn capture_formats_preserves_partial_metadata_coverage() {
    use serde_json::Value;
    use std::os::unix::fs::{symlink, DirBuilderExt};

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let db = fixture.0.join("catalog");
    let root = fixture.0.join("scope");
    for path in [&db, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    fs::write(root.join("visible.env"), b"EXAMPLE=SYNTHETIC\n").unwrap();
    symlink("visible.env", root.join("refused.env")).unwrap();
    let [db, keys, root] = [&db, &keys, &root].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let args = [
        "capture-formats",
        db,
        keys,
        domain,
        "partial",
        "preview",
        "--",
        root,
    ];
    let result = cli(&args);
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(result.stderr.is_empty());
    let receipt: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        receipt["capture"]["coverage"]["complete_within_requested_scope"],
        false
    );
    assert_eq!(receipt["observation"]["metadata_complete"], false);
    assert_eq!(receipt["observation"]["status"], "completed");
    assert_eq!(receipt["observation"]["items"][0]["status"], "observed");
    assert!(cli(&["get-format", db, keys, domain, "preview-00000"])
        .status
        .success());
    let replay = cli(&args);
    assert_eq!(replay.status.code(), Some(2), "{replay:?}");
    let replay: Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay["capture"]["reused"], true);
    assert_eq!(
        replay["capture"]["coverage"],
        receipt["capture"]["coverage"]
    );
    assert_eq!(replay["observation"]["processed_batches"], 0);
    query(&["verify", db, keys, domain]);
}

#[test]
fn file_history_replays_verified_formats_for_a_replacement_and_a_moved_object() {
    use ds_domain::file_objects::history::Page;
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, FileExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    let copied_path = fixture.0.join("copy");
    for path in [&db_path, &root_path, &copied_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let source_path = root_path.join("a-CANARY");
    let moved_path = root_path.join("z-CANARY");
    let [db, keys, root, source, moved, copied] = [
        &db_path,
        &keys_path,
        &root_path,
        &source_path,
        &moved_path,
        &copied_path,
    ]
    .map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let capture = |scan, prefix| {
        query(&[
            "capture-formats",
            db,
            keys,
            domain,
            scan,
            prefix,
            "--profile-registry",
            "4",
            "--with-headers",
            "--",
            root,
        ])
    };
    let history = |command, dir, scan, flags: &[&str]| {
        let mut args = vec![command, dir, keys, domain, scan, "occ.00000"];
        args.extend_from_slice(flags);
        cli(&args)
    };
    let decode = |out: std::process::Output| -> Value {
        assert!(out.status.success() && out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for forbidden in [
            "CANARY",
            "format_run",
            "location_tag",
            "object_tag",
            "boot_id",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        serde_json::from_str(text).unwrap()
    };

    fs::write(source, b"SQLite format 3\0").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(source)
        .unwrap()
        .set_len(16384)
        .unwrap();
    capture("origin", "old-label");
    fs::rename(source, moved).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(moved)
        .unwrap()
        .write_all_at(b"PK\x03\x04", 0)
        .unwrap();
    fs::write(source, br#"{"token":"value-CANARY"}"#).unwrap();
    capture("separated", "new-label");
    fs::write(source, b"[fixture]\nexample = 'value-CANARY'\n").unwrap();
    for index in 0..16 {
        let scan = format!("later-{index:02}");
        query(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--profile-registry",
            "4",
            "--save",
            db,
            keys,
            domain,
            &scan,
            "--",
            root,
        ]);
    }
    let first = history(
        "file-object-history-snapshot",
        db,
        "origin",
        &["--with-verified-formats"],
    );
    let page = decode(first.clone());
    assert!(Page::decode(&first.stdout).is_some());
    assert_eq!(page["schema_version"], 5);
    assert!(page.get("origin_decision").is_none());
    assert_eq!(page["items"][0]["location"]["object"], "different_tag");
    assert_eq!(page["items"][0]["object"]["metadata_changed"], false);
    assert_eq!(page["items"][0]["object"]["modified_time_changed"], true);
    let formats = &page["verified_formats"];
    assert_eq!(formats["through"], 3);
    assert_eq!(
        formats["origin"]["sample"]["observations"],
        json!(["sqlite-header", "prefix-sample"])
    );
    assert_eq!(formats["items"][0]["original_location"]["ordinal"], 0);
    assert_eq!(
        formats["items"][0]["original_location"]["sample"]["observations"][0],
        "json-object"
    );
    assert_eq!(formats["items"][0]["moved_object"]["ordinal"], 1);
    assert_eq!(
        formats["items"][0]["moved_object"]["sample"]["observations"],
        json!(["zip-header", "prefix-sample"])
    );
    assert_eq!(formats["items"][1]["moved_object"], Value::Null);

    let through = page["through"].as_i64().unwrap().to_string();
    let cursor = page["next_after"].as_i64().unwrap().to_string();
    let pinned = ["--through", &through, "--verified-formats-through", "3"];
    let direct = history("file-object-history", db, "origin", &pinned);
    let result = decode(direct.clone());
    let comparisons = &result["result"]["verified_format_comparisons"];
    assert_eq!(
        comparisons[0]["original_location"]["unavailable"],
        "prefix_sample"
    );
    assert_eq!(
        comparisons[0]["moved_object"]["header_comparison"]["label_changed"],
        true
    );
    assert_eq!(
        comparisons[1]["moved_object"]["unavailable"],
        "target_unobserved"
    );
    let mut different_rules = page.clone();
    different_rules["verified_formats"]["items"][0]["moved_object"]["sample"]["rule_version"] =
        json!(ds_domain::formats::RULE_VERSION - 1);
    let decoded_rules = Page::decode(&serde_json::to_vec(&different_rules).unwrap()).unwrap();
    let different_rules = serde_json::to_value(decoded_rules.view()).unwrap();
    let header =
        &different_rules["verified_format_comparisons"][0]["moved_object"]["header_comparison"];
    assert_eq!(header["earlier_label"], "sqlite-header");
    assert_eq!(header["later_label"], "zip-header");
    assert_eq!(header["label_changed"], Value::Null);
    let mut replay = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .env_clear()
        .arg("from-file-object-history")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    replay
        .stdin
        .take()
        .unwrap()
        .write_all(&first.stdout)
        .unwrap();
    assert_eq!(decode(replay.wait_with_output().unwrap()), result);
    for (field, invalid) in [
        ("/schema_version", json!(4)),
        ("/verified_formats/origin/sequence", json!(2)),
        ("/verified_formats/items/0/moved_object/ordinal", json!(0)),
        ("/verified_formats/items/0/moved_object/capture", json!(1)),
        (
            "/verified_formats/items/0/moved_object/sample/observed_at",
            json!("2000-01-01T00:00:00Z"),
        ),
    ] {
        let mut altered = page.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    for flags in [
        &[
            "--through",
            &through,
            "--with-verified-formats",
            "--after",
            &cursor,
        ][..],
        &["--verified-formats-through", "3", "--after", &cursor],
        &["--verified-formats-through", "4"],
    ] {
        assert!(!history("file-object-history", db, "origin", flags)
            .status
            .success());
    }
    let at = "2099-06-01T00:00:00Z";
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "separated",
        at,
        "--with-headers",
        "--",
        "occ.00001",
        "corrected-header",
        moved,
    ]);
    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "later-00",
        at,
        "--",
        "occ.00000",
        "new-config-format",
        source,
    ]);
    let current = decode(history(
        "file-object-history",
        db,
        "origin",
        &["--with-verified-formats"],
    ));
    assert_eq!(current["result"]["verified_formats"]["through"], 5);
    assert_eq!(
        current["result"]["verified_formats"]["items"][0]["moved_object"]["sequence"],
        4
    );
    let whole = decode(history(
        "file-object-history",
        db,
        "separated",
        &["--with-verified-formats"],
    ));
    let pair = &whole["result"]["verified_format_comparisons"][0]["original_location"];
    assert!(pair["observed_earlier_only"]
        .as_array()
        .unwrap()
        .contains(&json!("json-object")));
    assert!(pair["observed_later_only"]
        .as_array()
        .unwrap()
        .contains(&json!("toml")));

    assert_eq!(
        history("file-object-history-snapshot", db, "origin", &pinned).stdout,
        first.stdout
    );
    let tail = decode(history(
        "file-object-history",
        db,
        "origin",
        &[
            "--through",
            &through,
            "--verified-formats-through",
            "3",
            "--after",
            &cursor,
        ],
    ));
    assert_eq!(tail["result"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        tail["result"]["verified_formats"]["items"][0]["moved_object"],
        Value::Null
    );
    query(&["copy", db, keys, domain, copied, keys]);
    assert_eq!(
        history("file-object-history", copied, "origin", &pinned).stdout,
        direct.stdout
    );
    query(&["verify", copied, keys, domain]);
}

#[test]
fn reconciles_verified_formats_through_empty_pages_and_partial_coverage() {
    use ds_domain::formats::reconciliation::{Page, MAX_EXAMINED};
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    let copied_path = fixture.0.join("copy");
    for path in [&db_path, &root_path, &copied_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, root, copied] =
        [&db_path, &keys_path, &root_path, &copied_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let padding = MAX_EXAMINED + 2;
    for index in 0..padding {
        fs::write(root_path.join(format!("00-{index:04}-CANARY")), b"fixture").unwrap();
    }
    let write = |name, bytes: &[u8], size| {
        let path = root_path.join(name);
        fs::write(&path, bytes).unwrap();
        if let Some(size) = size {
            fs::OpenOptions::new()
                .write(true)
                .open(path)
                .unwrap()
                .set_len(size)
                .unwrap();
        }
    };
    for name in ["a-CANARY", "c-CANARY", "e-CANARY", "f-CANARY"] {
        write(name, br#"{"token":"value-CANARY"}"#, None);
    }
    write("b-CANARY", b"SQLite format 3\0", Some(16384));
    write("d-CANARY", b"SQLite format 3\0", Some(16384));

    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for forbidden in [
            "CANARY",
            "path_hex",
            "location_tag",
            "object_tag",
            "format_run",
            "boot_id",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        serde_json::from_str(text).unwrap()
    };
    let scan = |run, registry, expected| {
        decode(
            cli(&[
                "scan",
                "--summary",
                "--record-move-evidence",
                "--profile-registry",
                registry,
                "--save",
                db,
                keys,
                domain,
                run,
                "--",
                root,
            ]),
            expected,
        )
    };
    let observe = |scan, at, selected: &[(usize, &str, &str)]| {
        let mut args = vec![
            "observe-occurrence-formats".to_owned(),
            db.into(),
            keys.into(),
            domain.into(),
            String::from(scan),
            String::from(at),
            "--with-headers".into(),
            "--".into(),
        ];
        for &(index, report, name) in selected {
            args.extend([
                format!("occ.{:05}", padding + index),
                report.into(),
                root_path.join(name).into_os_string().into_string().unwrap(),
            ]);
        }
        query(&args.iter().map(String::as_str).collect::<Vec<_>>())
    };
    let first_at = "2099-06-01T00:00:00Z";
    let second_at = "2099-06-02T00:00:00Z";
    scan("first", "4", 0);
    observe(
        "first",
        first_at,
        &[
            (0, "first-a", "a-CANARY"),
            (1, "first-b", "b-CANARY"),
            (2, "first-c", "c-CANARY"),
            (3, "first-d", "d-CANARY"),
            (4, "first-e", "e-CANARY"),
        ],
    );
    write("a-CANARY", b"[fixture]\nexample='value-CANARY'\n", None);
    write("b-CANARY", b"PK\x03\x04", Some(16384));
    write("d-CANARY", br#"{"token":"value-CANARY"}"#, None);
    fs::remove_file(root_path.join("f-CANARY")).unwrap();
    write("g-CANARY", b"new fixture", None);
    symlink("c-CANARY", root_path.join("symlink-CANARY")).unwrap();
    let coverage = scan("second", "4", 2);
    assert_eq!(coverage["complete_within_requested_scope"], false);
    observe(
        "second",
        second_at,
        &[
            (0, "second-a", "a-CANARY"),
            (1, "second-b", "b-CANARY"),
            (2, "second-c", "c-CANARY"),
            (3, "second-d", "d-CANARY"),
            (5, "second-g", "g-CANARY"),
        ],
    );
    let run = |cmd, dir, runs: [&str; 2], extra: &[&str]| {
        let mut args = vec![cmd, dir, keys, domain, runs[0], runs[1]];
        args.extend_from_slice(extra);
        cli(&args)
    };
    let runs = ["first", "second"];
    let sparse = decode(
        run(
            "reconcile-formats",
            db,
            runs,
            &["--format-status", "changed"],
        ),
        0,
    );
    let page = &sparse["result"];
    assert_eq!(page["items"], json!([]));
    assert_eq!(page["window"]["examined"], MAX_EXAMINED);
    assert_eq!(page["window"]["next_after"], MAX_EXAMINED - 1);
    assert_eq!(page["window"]["through"], 10);
    let resume = (MAX_EXAMINED - 1).to_string();
    let with_references = ["--format-status", "changed", "--with-references"];
    let empty = decode(run("reconcile-formats", db, runs, &with_references), 0);
    assert_eq!(empty["result"]["items"], json!([]));
    assert_eq!(empty["result"]["window"]["next_after"], MAX_EXAMINED - 1);
    assert_eq!(empty["result"]["reference_coverage"]["through"], 0);
    let refused = run(
        "reconcile-formats",
        db,
        runs,
        &["--after", &resume, "--through", "10", "--with-references"],
    );
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    let changed = decode(
        run(
            "reconcile-formats",
            db,
            runs,
            &[
                "--format-status",
                "changed",
                "--after",
                &resume,
                "--through",
                "10",
            ],
        ),
        0,
    );
    let items = changed["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["comparison"]["pairing"], "same_recorded_location");
    assert!(items[0]["comparison"]["observed_later_only"]
        .as_array()
        .unwrap()
        .contains(&json!("toml")));
    assert_eq!(items[1]["status"], "metadata_equal");
    assert_eq!(
        items[1]["comparison"]["header_comparison"]["label_changed"],
        true
    );
    assert_eq!(changed["result"]["window"]["next_after"], Value::Null);

    let tail = (padding - 1).to_string();
    let pinned = ["--after", &tail, "--through", "10"];
    let projected = run("reconcile-formats-snapshot", db, runs, &pinned);
    assert!(Page::decode(&projected.stdout).is_some());
    let wire = decode(projected.clone(), 0);
    let direct = decode(run("reconcile-formats", db, runs, &pinned), 0);
    let items = direct["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 7);
    assert_eq!(items[2]["evidence_status"], "same_observations");
    assert_eq!(items[3]["evidence_status"], "incomparable");
    assert_eq!(items[4]["evidence_status"], "missing_observation");
    assert_eq!(items[5]["evidence_status"], "unpaired_location");
    assert_eq!(items[5]["status"], "unknown_in_second");
    assert_eq!(items[6]["status"], "only_in_second");
    assert!(items[6]["second"]["observation"]["sample"].is_object());
    let replay = |bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .arg("from-reconcile-formats")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    assert_eq!(decode(replay(&projected.stdout), 0), direct);

    let selection = ["--credential-rule", "potential-credential-field"];
    let assessed_args = [pinned.as_slice(), &selection].concat();
    let assessed_wire = run("reconcile-formats-snapshot", db, runs, &assessed_args);
    let assessed_view = decode(replay(&assessed_wire.stdout), 0);
    let assessed = assessed_view["result"]["items"].as_array().unwrap();
    assert_eq!(assessed.len(), 7);
    assert_eq!(
        assessed[0]["credential_review"],
        json!({"first":{"status":"observed"},"second":{"status":"no_match"},
               "transition":"observed_only_in_first"})
    );
    assert_eq!(
        assessed[1]["credential_review"]["first"]["reason"],
        "prefix_only"
    );
    assert_eq!(
        assessed[1]["credential_review"]["limitation"],
        "unassessed_sample"
    );
    assert_eq!(
        assessed[2]["credential_review"]["transition"],
        "observed_in_both"
    );
    assert_eq!(
        assessed[3]["credential_review"]["second"]["status"],
        "observed"
    );
    assert_eq!(
        assessed[3]["credential_review"]["transition"],
        "incomparable"
    );
    assert_eq!(
        assessed[4]["credential_review"]["limitation"],
        "missing_observation"
    );
    assert_eq!(
        assessed[5]["credential_review"]["limitation"],
        "unpaired_occurrence"
    );

    let assessed_input = decode(assessed_wire, 0);
    assert_eq!(assessed_input["schema_version"], 3);
    assert_eq!(
        assessed_input["window"]["filter"]["credential"]["label"],
        "potential-credential-field"
    );
    let mut older_rule = assessed_input.clone();
    older_rule["window"]["filter"]["credential"]["label"] =
        json!("credential-pattern-uri-user-password");
    older_rule["items"][0]["first"]["observation"]["sample"]["rule_version"] = json!(22);
    let older_review = decode(replay(&serde_json::to_vec(&older_rule).unwrap()), 0);
    assert_eq!(
        older_review["result"]["items"][0]["credential_review"],
        json!({
            "first":{"status":"unassessed","reason":"rule_version"},
            "second":{"status":"no_match"},
            "transition":"incomparable",
            "limitation":"different_rule_versions"
        })
    );
    let mut simultaneous = assessed_input;
    simultaneous["items"][0]["second"]["observation"]["sample"]["observed_at"] = json!(first_at);
    let simultaneous = decode(replay(&serde_json::to_vec(&simultaneous).unwrap()), 0);
    assert_eq!(
        simultaneous["result"]["items"][0]["credential_review"]["limitation"],
        "observation_order"
    );

    let transition = ["--credential-transition", "observed_only_in_first"];
    let filter = [selection.as_slice(), &transition].concat();
    let empty = decode(run("reconcile-formats", db, runs, &filter), 0);
    assert_eq!(empty["result"]["items"], json!([]));
    assert_eq!(empty["result"]["window"]["next_after"], MAX_EXAMINED - 1);
    let filtered_args = [
        ["--after", resume.as_str(), "--through", "10"].as_slice(),
        filter.as_slice(),
    ]
    .concat();
    let filtered_report = run("reconcile-formats-snapshot", db, runs, &filtered_args);
    let filtered = decode(replay(&filtered_report.stdout), 0);
    assert_eq!(filtered["result"]["items"], json!([assessed[0]]));
    assert_eq!(
        filtered,
        decode(run("reconcile-formats", db, runs, &filtered_args), 0)
    );
    let filtered_wire = decode(filtered_report.clone(), 0);
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/window/filter/credential", Value::Null),
        ("/window/filter/credential/label", json!("json-object")),
        (
            "/window/filter/credential/transition",
            json!("observed_only_in_second"),
        ),
    ] {
        let mut altered = filtered_wire.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    for flags in [&transition[..], &["--credential-rule", "json-object"]] {
        let refused = run("reconcile-formats", db, runs, flags);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    for (field, invalid) in [
        ("/window/examined", json!(MAX_EXAMINED + 1)),
        ("/window/next_after", json!(u32::MAX)),
        ("/items/0/status", json!("only_in_first")),
        ("/items/0/first/observation/ordinal", json!(padding + 1)),
        ("/items/0/second/observation/sequence", json!(11)),
        ("/items/0/second/observation/capture", json!(1)),
    ] {
        let mut altered = wire.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut altered = wire;
    altered["items"][1]["second"]["observation"]["sample"]["rule_version"] =
        json!(ds_domain::formats::RULE_VERSION - 1);
    let page = Page::decode(&serde_json::to_vec(&altered).unwrap()).unwrap();
    let incompatible = serde_json::to_value(page.view()).unwrap();
    assert_eq!(incompatible["items"][1]["evidence_status"], "incomparable");
    assert_eq!(
        incompatible["items"][1]["comparison"]["header_comparison"]["label_changed"],
        Value::Null
    );

    assert!(!run("reconcile-formats", db, runs, &["--after", &tail])
        .status
        .success());
    assert!(!run("reconcile-formats", db, ["second", "first"], &[])
        .status
        .success());
    scan("different-registry", "3", 2);
    assert!(!run(
        "reconcile-formats",
        db,
        ["first", "different-registry"],
        &[]
    )
    .status
    .success());
    observe("second", second_at, &[(4, "later-e", "e-CANARY")]);
    let updated = decode(
        run(
            "reconcile-formats",
            db,
            runs,
            &[
                "--after",
                &tail,
                "--through",
                "11",
                "--format-status",
                "same_observations",
            ],
        ),
        0,
    );
    assert_eq!(updated["result"]["items"].as_array().unwrap().len(), 2);
    query(&["copy", db, keys, domain, copied, keys]);
    assert_eq!(
        run("reconcile-formats-snapshot", db, runs, &pinned).stdout,
        projected.stdout
    );
    assert_eq!(
        run("reconcile-formats-snapshot", copied, runs, &pinned).stdout,
        projected.stdout
    );
    assert_eq!(
        run("reconcile-formats-snapshot", copied, runs, &filtered_args).stdout,
        filtered_report.stdout
    );
    query(&["verify", copied, keys, domain]);
}

#[test]
fn reconciles_the_moved_file_object_separately_from_its_replacement() {
    use ds_domain::formats::reconciliation::Page;
    use serde_json::{json, Value};
    use std::{
        io::Write,
        os::unix::fs::{symlink, DirBuilderExt, FileExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("scope-CANARY");
    let copy_path = fixture.0.join("copy");
    for path in [&db_path, &root_path, &copy_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [db, keys, root, copied] =
        [&db_path, &keys_path, &root_path, &copy_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    let file = |name| root_path.join(name);
    let original = br#"{"token":"first-CANARY"}"#;
    fs::write(file("a-CANARY"), original).unwrap();
    let binary = fs::File::create(file("b-CANARY")).unwrap();
    binary.set_len(16384).unwrap();
    binary.write_all_at(b"SQLite format 3\0", 0).unwrap();
    for name in ["c-CANARY", "d-CANARY", "e-CANARY"] {
        fs::write(file(name), original).unwrap();
    }
    fs::hard_link(file("e-CANARY"), file("f-CANARY")).unwrap();
    for n in 0..32 {
        fs::write(root_path.join(format!("p{n:02}-CANARY")), original).unwrap();
    }

    let decode = |out: std::process::Output, expected| -> Value {
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        assert!(out.stderr.is_empty(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        for forbidden in [
            "CANARY",
            "path_hex",
            "\"object_tag\"",
            "location_tag",
            "boot_id",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        serde_json::from_str(text).unwrap()
    };
    let capture = |scan, prefix, expected| {
        decode(
            cli(&[
                "capture-formats",
                db,
                keys,
                domain,
                scan,
                prefix,
                "--with-headers",
                "--",
                root,
            ]),
            expected,
        )
    };
    let query_formats = |cmd, dir, second, flags: &[&str]| {
        let mut args = vec![cmd, dir, keys, domain, "origin", second];
        args.extend_from_slice(flags);
        cli(&args)
    };
    let initial = capture("origin", "old", 0);
    assert_eq!(
        initial["observation"]["items"].as_array().unwrap().len(),
        36
    );
    fs::rename(file("a-CANARY"), file("y-CANARY")).unwrap();
    fs::write(file("y-CANARY"), b"[fixture]\nexample='new-CANARY'\n").unwrap();
    fs::write(file("a-CANARY"), br#"{"token":"replacement-CANARY"}"#).unwrap();
    fs::rename(file("b-CANARY"), file("z-CANARY")).unwrap();
    binary.write_all_at(b"PK\x03\x04", 0).unwrap();
    drop(binary);
    fs::remove_file(file("d-CANARY")).unwrap();
    for n in 0..32 {
        fs::rename(
            root_path.join(format!("p{n:02}-CANARY")),
            root_path.join(format!("q{n:02}-CANARY")),
        )
        .unwrap();
    }
    symlink("c-CANARY", file("symlink-CANARY")).unwrap();
    let later = capture("later", "new", 2);
    assert_eq!(later["observation"]["items"].as_array().unwrap().len(), 36);

    let path = decode(query_formats("reconcile-formats", db, "later", &[]), 0);
    assert_eq!(
        path["result"]["items"][0]["evidence_status"],
        "same_observations"
    );
    assert_eq!(
        path["result"]["items"][0]["second"]["position"]["ordinal"],
        0
    );
    let objects = decode(
        query_formats("reconcile-formats", db, "later", &["--by-file-object"]),
        0,
    );
    let page = &objects["result"];
    assert_eq!(
        page["object_coverage"],
        json!({"first_tagged":36,"second_tagged":36,"moved_only":false})
    );
    assert_eq!(page["items"][0]["second"]["position"]["ordinal"], 36);
    assert_eq!(
        page["items"][0]["object_evidence"],
        "matched_at_different_location"
    );
    assert_eq!(page["items"][0]["evidence_status"], "changed");
    assert_eq!(
        page["items"][0]["comparison"]["pairing"],
        "unique_file_object_tag"
    );
    assert_eq!(
        page["items"][1]["comparison"]["header_comparison"]["label_changed"],
        true
    );
    assert_eq!(
        page["items"][2]["object_evidence"],
        "matched_at_same_location"
    );
    assert_eq!(page["items"][3]["object_evidence"], "no_matching_tag");
    assert_eq!(page["items"][3]["status"], Value::Null);
    assert_eq!(page["items"][4]["object_evidence"], "untracked");
    assert_eq!(page["items"][5]["object_evidence"], "untracked");

    let unpaired = decode(
        query_formats(
            "reconcile-formats",
            db,
            "later",
            &["--by-file-object", "--format-status", "unpaired_object"],
        ),
        0,
    );
    let unpaired = unpaired["result"]["items"].as_array().unwrap();
    assert_eq!(unpaired.len(), 6);
    assert_eq!(unpaired[3]["first"], Value::Null);
    assert_eq!(unpaired[3]["second"]["position"]["ordinal"], 0);
    assert_eq!(unpaired[3]["object_evidence"], "no_matching_tag");
    assert_eq!(
        unpaired[3]["second"]["observation"]["sample"]["observations"][0],
        "json-object"
    );

    let rule = [
        "--moved-only",
        "--credential-rule",
        "potential-credential-field",
        "--credential-transition",
        "observed_only_in_first",
    ];
    let with_rule = query_formats("reconcile-formats-snapshot", db, "later", &rule);
    assert!(Page::decode(&with_rule.stdout).is_some());
    let with_rule = decode(with_rule, 0);
    assert_eq!(with_rule["schema_version"], 3);
    assert_eq!(with_rule["items"].as_array().unwrap().len(), 1);
    assert_eq!(with_rule["items"][0]["second"]["position"]["ordinal"], 36);
    assert_eq!(
        with_rule["items"][0]["object_evidence"],
        "matched_at_different_location"
    );
    assert_eq!(with_rule["object_coverage"]["moved_only"], true);

    let pinned = ["--moved-only", "--through", "72"];
    let first_page = query_formats("reconcile-formats-snapshot", db, "later", &pinned);
    let wire = decode(first_page.clone(), 0);
    let page = Page::decode(&first_page.stdout).unwrap();
    assert_eq!(page.items.len(), 32);
    assert_eq!(page.window.next_after, Some(35));
    assert_eq!(wire["schema_version"], 2);
    let tail = decode(
        query_formats(
            "reconcile-formats",
            db,
            "later",
            &["--moved-only", "--through", "72", "--after", "35"],
        ),
        0,
    );
    assert_eq!(tail["result"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(tail["result"]["window"]["next_after"], Value::Null);
    let direct = decode(query_formats("reconcile-formats", db, "later", &pinned), 0);
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    assert_eq!(
        decode(pipe(&["from-reconcile-formats"], &first_page.stdout), 0),
        direct
    );
    for (field, invalid) in [
        ("/schema_version", json!(1)),
        ("/object_coverage/second_tagged", json!(39)),
        ("/object_coverage/second_tagged", json!(1)),
        (
            "/items/0/object_evidence",
            json!("matched_at_same_location"),
        ),
        ("/items/0/second", Value::Null),
    ] {
        let mut altered = wire.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }
    let mut duplicated = wire;
    duplicated["items"][1]["second"]["position"]["ordinal"] = json!(36);
    duplicated["items"][1]["second"]["observation"]["ordinal"] = json!(36);
    assert!(Page::decode(&serde_json::to_vec(&duplicated).unwrap()).is_none());
    assert!(!query_formats(
        "reconcile-formats",
        db,
        "later",
        &["--moved-only", "--after", "35"]
    )
    .status
    .success());

    let no_references = [
        rule.as_slice(),
        &["--through", "72", "--references-through", "0"],
    ]
    .concat();
    let frozen = query_formats("reconcile-formats-snapshot", db, "later", &no_references);
    let empty = decode(frozen.clone(), 0);
    assert_eq!(empty["schema_version"], 4);
    assert_eq!(
        empty["references"]["first"]["summary"]["receipt"],
        Value::Null
    );
    assert_eq!(empty["references"]["second"]["items"], json!([]));
    let observed = ds_domain::graph::timestamp("2099-06-02T00:00:00Z")
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let declaration = |workload, ordinal: u64| {
        json!({
            "workload": workload,
            "occurrence": ordinal,
            "observed_ns": if workload == 7 { observed + 30_000_000_000_i64 } else { observed },
            "valid_from_ns": observed,
            "valid_to_ns": observed + 60_000_000_000_i64
        })
    };
    let tail_ordinal = tail["result"]["items"][0]["second"]["position"]["ordinal"]
        .as_u64()
        .unwrap();
    for (run, declarations) in [
        ("origin", vec![declaration(7, 0)]),
        (
            "later",
            vec![
                declaration(29, 0),
                declaration(17, 36),
                declaration(23, tail_ordinal),
            ],
        ),
    ] {
        let exported = pipe(
            &["lineage-snapshot", db, keys, domain, run],
            &serde_json::to_vec(&declarations).unwrap(),
        );
        assert!(exported.status.success(), "{exported:?}");
        assert_eq!(
            decode(
                pipe(&["put-lineage", db, keys, domain, run], &exported.stdout),
                0
            ),
            json!({"stored":true})
        );
    }
    assert_eq!(
        query_formats("reconcile-formats-snapshot", db, "later", &no_references).stdout,
        frozen.stdout
    );
    let latest_args = [rule.as_slice(), &["--through", "72", "--with-references"]].concat();
    let latest = query_formats("reconcile-formats-snapshot", db, "later", &latest_args);
    let attached = decode(latest.clone(), 0);
    assert!(Page::decode(&latest.stdout).is_some());
    assert_eq!(attached["references"]["through"], 2);
    assert_eq!(attached["references"]["second"]["summary"]["declared"], 3);
    let derived = decode(pipe(&["from-reconcile-formats"], &latest.stdout), 0);
    let row = &derived["result"]["items"][0];
    assert_eq!(
        row["credential_review"]["transition"],
        "observed_only_in_first"
    );
    assert_eq!(
        row["workload_references"]["first"],
        json!([declaration(7, 0)])
    );
    assert_eq!(
        row["workload_references"]["second"],
        json!([declaration(17, 36)])
    );
    let paired_snapshot = |with_references, references_through| {
        let query = json!({
            "schema_version":1,"earlier":"origin","later":"later","through":72,
            "with_references":with_references,"references_through":references_through,
            "pairs":[{"earlier":{"ordinal":0},"later":{"ordinal":36}}]
        });
        let output = pipe(
            &["compare-occurrence-formats", db, keys, domain],
            &serde_json::to_vec(&query).unwrap(),
        );
        assert!(output.status.success(), "{output:?}");
        let version = if with_references { 2 } else { 1 };
        assert_eq!(decode(output.clone(), 0)["schema_version"], version);
        output.stdout
    };
    let latest_pair = paired_snapshot(true, None);
    let replay_pair = |bytes: &[u8], flags: &[&str]| {
        let mut args = vec!["from-occurrence-format-comparison"];
        args.extend_from_slice(flags);
        pipe(&args, bytes)
    };
    let with_pairs = decode(replay_pair(&latest_pair, &[]), 0);
    assert_eq!(with_pairs["result"]["reference_coverage"]["through"], 2);
    assert_eq!(
        with_pairs["result"]["rows"][0]["workload_references"],
        row["workload_references"]
    );
    let before_later_attachment = decode(replay_pair(&paired_snapshot(true, Some(1)), &[]), 0);
    assert_eq!(
        before_later_attachment["result"]["rows"][0]["workload_references"],
        json!({"first":[declaration(7, 0)],"second":[]})
    );
    assert_eq!(
        derived,
        decode(
            query_formats("reconcile-formats", db, "later", &latest_args),
            0
        )
    );
    let start = "2099-06-02T00:00:00Z";
    let end = "2099-06-02T00:01:00Z";
    let times = ["--reference-times", start, end];
    let impact = |flags: &[&str]| {
        let query = ["from-reconcile-formats"]
            .into_iter()
            .chain(flags.iter().copied())
            .collect::<Vec<_>>();
        let output = decode(pipe(&query, &latest.stdout), 0);
        assert_eq!(
            decode(
                query_formats(
                    "reconcile-formats",
                    db,
                    "later",
                    &[latest_args.as_slice(), flags].concat(),
                ),
                0
            ),
            output
        );
        output["result"].clone()
    };
    let at = impact(&times);
    assert_eq!(
        at["reference_times"],
        json!({
            "first_at_ns":observed,
            "second_at_ns":observed + 60_000_000_000_i64,
            "known_at_ns":observed + 60_000_000_000_i64
        })
    );
    let row = &at["items"][0];
    assert!(row.get("workload_references").is_none());
    assert_eq!(
        row["workload_impact"],
        json!({
            "first":{"active":[declaration(7, 0)],"not_yet_effective":0,"ended":0},
            "second":{"active":[],"not_yet_effective":0,"ended":1}
        })
    );
    let as_known_at_start = impact(&[times.as_slice(), &["--references-known-at", start]].concat());
    assert_eq!(
        as_known_at_start["items"][0]["workload_impact"],
        json!({
            "first":{"active":[],"not_yet_effective":0,"ended":0},
            "second":{"active":[],"not_yet_effective":0,"ended":1}
        })
    );
    let before_start = impact(&[
        "--reference-times",
        "2099-06-01T23:59:59Z",
        "2099-06-01T23:59:59Z",
        "--references-known-at",
        end,
    ]);
    assert_eq!(
        before_start["items"][0]["workload_impact"],
        json!({
            "first":{"active":[],"not_yet_effective":1,"ended":0},
            "second":{"active":[],"not_yet_effective":1,"ended":0}
        })
    );
    let at_start_both = impact(&["--reference-times", start, start]);
    assert_eq!(
        at_start_both["items"][0]["workload_impact"]["second"]["active"],
        json!([declaration(17, 36)])
    );
    for flags in [
        times.as_slice(),
        &["--reference-times", start, start],
        &[
            "--reference-times",
            start,
            end,
            "--references-known-at",
            start,
        ],
    ] {
        let paired = decode(replay_pair(&latest_pair, flags), 0);
        let reconciled = impact(flags);
        let paired_row = &paired["result"]["rows"][0];
        assert!(paired_row.get("workload_references").is_none());
        assert_eq!(
            paired["result"]["reference_times"],
            reconciled["reference_times"]
        );
        assert_eq!(
            paired_row["workload_impact"],
            reconciled["items"][0]["workload_impact"]
        );
        assert_eq!(paired["result"]["through"], 72);
        assert_eq!(paired["result"]["reference_coverage"]["through"], 2);
    }
    for (bytes, flags) in [
        (&latest_pair[..], &["--reference-times", end, start][..]),
        (&latest_pair[..], &["--references-known-at", start][..]),
        (&paired_snapshot(false, None)[..], &times[..]),
    ] {
        let refused = replay_pair(bytes, flags);
        assert_eq!(refused.status.code(), Some(1), "{refused:?}");
        assert!(refused.stdout.is_empty());
    }
    for (bytes, flags) in [
        (
            latest.stdout.as_slice(),
            &["--reference-times", end, start][..],
        ),
        (
            &latest.stdout,
            &["--reference-times", "2010-01-01T00:00:00Z", end],
        ),
        (&latest.stdout, &["--references-known-at", end]),
        (&first_page.stdout, times.as_slice()),
    ] {
        let args = ["from-reconcile-formats"]
            .into_iter()
            .chain(flags.iter().copied())
            .collect::<Vec<_>>();
        let refused = pipe(&args, bytes);
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
    }
    let first_receipt_args = [
        rule.as_slice(),
        &["--through", "72", "--references-through", "1"],
    ]
    .concat();
    let first_receipt = decode(
        query_formats("reconcile-formats", db, "later", &first_receipt_args),
        0,
    );
    assert_eq!(
        first_receipt["result"]["reference_coverage"]["first"]["receipt"],
        1
    );
    assert_eq!(
        first_receipt["result"]["items"][0]["workload_references"]["second"],
        json!([])
    );
    let continued = decode(
        query_formats(
            "reconcile-formats",
            db,
            "later",
            &[
                "--moved-only",
                "--after",
                "35",
                "--through",
                "72",
                "--references-through",
                "2",
            ],
        ),
        0,
    );
    assert_eq!(
        continued["result"]["items"][0]["workload_references"]["second"],
        json!([declaration(23, tail_ordinal)])
    );
    for (field, invalid) in [
        ("/schema_version", json!(3)),
        ("/references/through", json!(1)),
        ("/references/second/summary/receipt", json!(1)),
        ("/references/second/summary/declared", json!(0)),
        ("/references/second/items/0/occurrence", json!(0)),
        ("/references/second/items/0/observed_ns", json!(1)),
        ("/references/second/items/0/valid_to_ns", json!(observed)),
    ] {
        let mut altered = attached.clone();
        *altered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&altered).unwrap()).is_none(),
            "{field}"
        );
    }

    query(&[
        "observe-occurrence-formats",
        db,
        keys,
        domain,
        "later",
        "2099-06-02T00:00:00Z",
        "--with-headers",
        "--",
        "occ.00037",
        "newest-zip",
        file("z-CANARY").to_str().unwrap(),
    ]);
    decode(
        cli(&[
            "scan",
            "--summary",
            "--profile-registry",
            "4",
            "--save",
            db,
            keys,
            domain,
            "without-object-capture",
            "--",
            root,
        ]),
        2,
    );
    assert!(!query_formats(
        "reconcile-formats",
        db,
        "without-object-capture",
        &["--by-file-object"]
    )
    .status
    .success());
    query(&["copy", db, keys, domain, copied, keys]);
    assert_eq!(
        query_formats("reconcile-formats-snapshot", copied, "later", &pinned).stdout,
        first_page.stdout
    );
    assert_eq!(
        query_formats("reconcile-formats-snapshot", copied, "later", &latest_args).stdout,
        latest.stdout
    );
    query(&["verify", copied, keys, domain]);
}

#[test]
fn local_file_object_history_replays_a_metadata_only_snapshot() {
    use std::{
        io::Write,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        process::Stdio,
    };

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let scope = fixture.0.join("SYNTHETIC-HISTORY-CANARY");
    for path in [&catalog, &scope] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let file = scope.join("key-CANARY.pem");
    fs::write(&file, b"synthetic-private-value-CANARY").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let [db, keys, root] = [&catalog, &keys_path, &scope].map(|path| path.to_str().unwrap());
    let domain = "domain.local";
    for run in ["origin", "steady", "later"] {
        if run == "later" {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
        }
        let scan = query(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db,
            keys,
            domain,
            run,
            "--",
            root,
        ]);
        assert_eq!(scan["unique_candidates"], 1);
    }
    let export = [
        "file-object-history-snapshot",
        db,
        keys,
        domain,
        "origin",
        "occ.00000",
    ];
    let snapshot = cli(&export);
    assert!(
        snapshot.status.success() && snapshot.stderr.is_empty(),
        "{snapshot:?}"
    );
    let bytes = std::str::from_utf8(&snapshot.stdout).unwrap();
    for forbidden in [
        "CANARY",
        "path_hex",
        "object_tag",
        "epoch_tag",
        "modification_tag",
        "change_tag",
    ] {
        assert!(!bytes.contains(forbidden), "{forbidden}");
    }
    let replay = |bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .arg("from-file-object-history")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    let direct = query(&[
        "file-object-history",
        db,
        keys,
        domain,
        "origin",
        "occ.00000",
    ]);
    let reopened = replay(&snapshot.stdout);
    assert!(reopened.status.success(), "{reopened:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&reopened.stdout).unwrap(),
        direct
    );
    assert_eq!(direct["synthetic"], false);
    let rows = direct["result"]["items"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    if rows[0]["object"]["reason"] != "origin_untagged"
        || std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_some()
    {
        for row in rows {
            assert_eq!(row["object"]["status"], "matched");
            assert_eq!(row["object"]["metadata_changed"], false);
            assert_eq!(row["object"]["modified_time_changed"], false);
        }
        assert_eq!(rows[0]["object"]["version_metadata_changed"], false);
        assert_eq!(rows[1]["object"]["version_metadata_changed"], true);
        assert_eq!(direct["result"]["schema_version"], 6);
    }

    let mut altered: serde_json::Value = serde_json::from_slice(&snapshot.stdout).unwrap();
    altered["local_metadata"]["schema_version"] = serde_json::json!(2);
    let invalid = replay(&serde_json::to_vec(&altered).unwrap());
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    let annotated = cli(&[&export[..], &["--identity-at", "2099-06-02T00:00:00Z"]].concat());
    assert!(!annotated.status.success());
    assert!(annotated.stdout.is_empty());
    let redirected = fixture.0.join("redirected");
    let output = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(export)
        .stdout(fs::File::create(&redirected).unwrap())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::metadata(redirected).unwrap().len(), 0);
}

#[test]
fn file_object_history_distinguishes_a_move_replacement_and_same_size_edit() {
    use ds_domain::file_objects::history::Page;
    use serde_json::Value;
    use std::{
        io::Write,
        os::unix::fs::DirBuilderExt,
        process::Stdio,
        time::{Duration, UNIX_EPOCH},
    };

    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let copied = fixture.0.join("copy");
    let root = fixture.0.join("SYNTHETIC-OBJECT-CANARY");
    let other = fixture.0.join("other-scope");
    for path in [&catalog, &copied, &root, &other] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let path = root.join("a-CANARY.env");
    let moved = root.join("moved.env");
    let keys = keys.to_str().unwrap();
    let catalog = catalog.to_str().unwrap();
    let copied = copied.to_str().unwrap();
    let domain = "domain.synthetic";
    let scan = |run: &str, scope: &Path, tracked| {
        let mut args = vec!["scan", "--summary", "--save", catalog, keys, domain, run];
        if tracked {
            args.push("--record-move-evidence");
        }
        args.push(scope.to_str().unwrap());
        query(&args)
    };
    let set_time = |path: &Path, seconds| {
        let file = fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_times(
            fs::FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(seconds)),
        )
        .unwrap();
    };
    fs::write(&path, "a").unwrap();
    set_time(&path, 1_700_000_000);
    scan("origin", &root, true);
    scan("steady", &root, true);
    fs::rename(&path, &moved).unwrap();
    fs::write(&path, "b").unwrap();
    scan("at-another-location", &root, true);
    fs::write(&moved, "c").unwrap();
    set_time(&moved, 1_700_000_120);
    scan("edited", &root, true);
    scan("untracked", &root, false);
    scan("another-scope", &other, true);
    for index in 0..14 {
        scan(&format!("later-{index}"), &root, true);
    }
    let read = |command, dir, extra: &[&str]| {
        let mut args = vec![command, dir, keys, domain, "origin", "occ.00000"];
        args.extend_from_slice(extra);
        cli(&args)
    };
    let first = read("file-object-history-snapshot", catalog, &[]);
    assert!(
        first.status.success() && first.stderr.is_empty(),
        "{first:?}"
    );
    let text = std::str::from_utf8(&first.stdout).unwrap();
    for forbidden in [
        "CANARY",
        "location_tag",
        "object_tag",
        "epoch_tag",
        "modification_tag",
        "boot_id",
    ] {
        assert!(!text.contains(forbidden));
    }
    let history = Page::decode(&first.stdout).unwrap();
    let page: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(history.items.len(), 16);
    assert_eq!(page["items"][3]["object"]["reason"], "target_untracked");
    if page["items"][0]["object"]["reason"] == "origin_untagged"
        && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none()
    {
        return;
    }
    assert_eq!(page["items"][0]["location"]["object"], "same_tag");
    assert_eq!(page["items"][0]["object"]["modified_time_changed"], false);
    assert_eq!(page["items"][1]["location"]["object"], "different_tag");
    assert_eq!(page["items"][1]["object"]["position"]["ordinal"], 1);
    assert_eq!(page["items"][1]["object"]["same_path"], false);
    assert_eq!(page["items"][1]["object"]["modified_time_changed"], false);
    assert_eq!(page["items"][2]["object"]["modified_time_changed"], true);
    assert_eq!(page["items"][2]["object"]["metadata_changed"], false);
    assert_eq!(page["schema_version"], 1);
    assert!(page["items"][2]["object"]
        .get("version_metadata_changed")
        .is_none());
    let with_versions = read(
        "file-object-history-snapshot",
        catalog,
        &["--with-version-evidence"],
    );
    assert!(with_versions.status.success(), "{with_versions:?}");
    let page: Value = serde_json::from_slice(&with_versions.stdout).unwrap();
    assert_eq!(page["schema_version"], 6);
    assert_eq!(
        page["items"][0]["object"]["version_metadata_changed"],
        false
    );
    assert_eq!(page["items"][2]["object"]["version_metadata_changed"], true);
    assert!(Page::decode(&with_versions.stdout).is_some());
    let through = history.through.to_string();
    let after = history.next_after.unwrap().to_string();
    let flags = ["--through", &through, "--after", &after];
    scan("after-watermark", &root, true);
    let tail = read("file-object-history-snapshot", catalog, &flags);
    let history_tail = Page::decode(&tail.stdout).unwrap();
    assert_eq!(history_tail.items.len(), 2);
    assert!(history_tail.next_after.is_none());
    assert!(history_tail
        .items
        .iter()
        .all(|item| item.capture.sequence <= history.through));
    let direct = read("file-object-history", catalog, &["--through", &through]);
    let reopen = |snapshot: &[u8]| {
        let mut replay = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .arg("from-file-object-history")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        replay.stdin.take().unwrap().write_all(snapshot).unwrap();
        replay.wait_with_output().unwrap()
    };
    let resumed = reopen(&first.stdout);
    assert!(resumed.status.success() && direct.status.success());
    assert_eq!(resumed.stdout, direct.stdout);
    assert!(
        !read("file-object-history-snapshot", catalog, &["--after", "-1"])
            .status
            .success()
    );

    let effective = "2099-06-02T00:00:00Z";
    let assign = |entry: &[&str]| {
        let mut args = vec!["assign", catalog, keys, domain];
        args.extend_from_slice(entry);
        query(&args);
    };
    assign(&["origin", "occ.00000", "1", "0", "7", "1", effective]);
    assign(&[
        "at-another-location",
        "occ.00000",
        "2",
        "0",
        "91",
        "1",
        effective,
    ]);
    assign(&[
        "at-another-location",
        "occ.00001",
        "3",
        "0",
        "7",
        "2",
        effective,
    ]);
    assign(&["later-13", "occ.00001", "4", "0", "7", "2", effective]);
    let selected = ["--through", &through, "--identity-at", effective];
    let enrolled = read("file-object-history-snapshot", catalog, &selected);
    assert!(enrolled.status.success(), "{enrolled:?}");
    let membership_page = Page::decode(&enrolled.stdout).unwrap();
    let origin = membership_page.origin_decision.as_ref().unwrap();
    assert_eq!(origin.declaration.unwrap().declaration.version, 1);
    let steady = membership_page.items[0].membership.as_ref().unwrap();
    assert!(steady
        .original_location
        .as_ref()
        .unwrap()
        .declaration
        .is_none());
    assert!(steady.moved_object.is_none());
    let relocated = membership_page.items[1].membership.as_ref().unwrap();
    assert_eq!(
        relocated
            .original_location
            .as_ref()
            .unwrap()
            .declaration
            .unwrap()
            .declaration
            .asset,
        91
    );
    assert_eq!(
        relocated
            .moved_object
            .as_ref()
            .unwrap()
            .declaration
            .unwrap()
            .declaration
            .version,
        2
    );
    assert!(membership_page.items[3]
        .membership
        .as_ref()
        .unwrap()
        .moved_object
        .is_none());
    let cutoff = origin.through.to_string();
    let pinned = [
        "--through",
        &through,
        "--identity-at",
        effective,
        "--identity-through",
        &cutoff,
    ];
    let earlier = read(
        "file-object-history-snapshot",
        catalog,
        &[
            "--through",
            &through,
            "--identity-at",
            "2099-06-01T00:00:00Z",
            "--identity-through",
            &cutoff,
        ],
    );
    assert!(Page::decode(&earlier.stdout)
        .unwrap()
        .origin_decision
        .unwrap()
        .declaration
        .is_none());

    use ds_domain::formats::{Format, FormatSnapshot, FormatTreeCoverage, RULE_VERSION};
    use serde_json::json;
    let pipe = |args: &[&str], bytes: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .env_clear()
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
    };
    let save_format = |run, bytes: &[u8]| {
        pipe(&["put-format", catalog, keys, domain, run], bytes);
    };
    let literal = fixture.0.join("format-literal-CANARY");
    let reference = fixture.0.join("format-reference-CANARY");
    let empty = fixture.0.join("format-empty-CANARY");
    fs::write(&literal, br#"{"token":"value-CANARY"}"#).unwrap();
    fs::write(&reference, br#"{"token":"${VARIABLE_CANARY}"}"#).unwrap();
    fs::write(&empty, br#"{"token":""}"#).unwrap();
    let first_observed = "2099-06-01T00:00:00Z";
    let next_observed = "2099-06-01T12:00:00Z";
    let origins = cli(&[
        "synthetic-format-files",
        first_observed,
        "--",
        literal.to_str().unwrap(),
    ]);
    let targets = cli(&[
        "synthetic-format-files",
        next_observed,
        "--",
        reference.to_str().unwrap(),
        empty.to_str().unwrap(),
    ]);
    assert!(origins.status.success() && targets.status.success());
    save_format("origin-format", &origins.stdout);
    save_format("target-formats", &targets.stdout);
    let mut older_rule: Value = serde_json::from_slice(&targets.stdout).unwrap();
    older_rule["rule_version"] = json!(RULE_VERSION - 1);
    save_format("older-rule", &serde_json::to_vec(&older_rule).unwrap());
    let prefix = FormatSnapshot::with_prefix_samples(
        next_observed,
        vec![(Format::SqliteHeader, Default::default())],
        Some(FormatTreeCoverage {
            entries_visited: 1,
            files_classified: 1,
            skipped_oversized: 0,
            skipped_sample_limit: 0,
        }),
        vec![0],
    )
    .unwrap();
    save_format("prefix-format", &prefix.encode().unwrap());
    let declare_format = |fields: &[&str]| {
        query(
            &[
                &["declare-identity-format", catalog, keys, domain][..],
                fields,
            ]
            .concat(),
        )
    };
    declare_format(&["1", "0", effective, "origin-format", "0"]);
    let location_format = declare_format(&["2", "0", effective, "target-formats", "0"]);
    let object_format = declare_format(&["3", "0", effective, "target-formats", "1"]);
    declare_format(&["4", "0", effective, "older-rule", "0"]);
    let mut with_formats = pinned.to_vec();
    with_formats.push("--with-format-evidence");
    let typed = read("file-object-history-snapshot", catalog, &with_formats);
    assert!(typed.status.success(), "{typed:?}");
    let parsed = Page::decode(&typed.stdout).unwrap();
    let format_cutoff = parsed.format_evidence.as_ref().unwrap().through.to_string();
    let mut pinned_formats = pinned.to_vec();
    pinned_formats.extend_from_slice(&["--formats-through", &format_cutoff]);
    let with_comparisons = reopen(&typed.stdout);
    assert!(with_comparisons.status.success());
    assert_eq!(
        with_comparisons.stdout,
        read("file-object-history", catalog, &pinned_formats).stdout
    );
    let output_text = std::str::from_utf8(&with_comparisons.stdout).unwrap();
    for forbidden in [
        "CANARY",
        "target-formats",
        "origin-format",
        "location_tag",
        "object_tag",
    ] {
        assert!(!output_text.contains(forbidden));
    }
    let compared: Value = serde_json::from_slice(&with_comparisons.stdout).unwrap();
    let rows = &compared["result"]["format_comparisons"];
    assert_eq!(
        rows[0]["original_location"]["unavailable"],
        "target_undeclared"
    );
    assert_eq!(rows[1]["original_location"]["pairing"], "file_history");
    assert_eq!(
        rows[1]["original_location"]["observed_later_only"],
        json!(["credential-value-reference"])
    );
    assert_eq!(
        rows[1]["moved_object"]["observed_later_only"],
        json!(["credential-value-empty"])
    );
    let page: Value = serde_json::from_slice(&typed.stdout).unwrap();
    assert_eq!(page["schema_version"], 3);
    assert!(page.get("format_comparisons").is_none());
    for (field, invalid) in [
        ("/schema_version", json!(2)),
        ("/format_evidence/through", json!(1)),
        ("/format_evidence/items", json!([])),
        (
            "/format_evidence/items/1/moved_object/membership_sequence",
            json!(2),
        ),
        ("/format_evidence/origin/effective_ns", json!(0)),
    ] {
        let mut tampered = page.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            Page::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }

    let mut formats_tail = pinned_formats.clone();
    formats_tail.extend_from_slice(&["--after", &after]);
    let tail_with_formats = read("file-object-history", catalog, &formats_tail);
    assert!(tail_with_formats.status.success());
    let tail_view: Value = serde_json::from_slice(&tail_with_formats.stdout).unwrap();
    let incomparable = &tail_view["result"]["format_comparisons"][1]["moved_object"];
    assert_eq!(incomparable["comparability"], "different_detector_rules");
    assert!(incomparable.get("credential_evidence_changes").is_none());
    let mut missing_watermark = with_formats.clone();
    missing_watermark.extend_from_slice(&["--after", &after]);
    assert!(!read("file-object-history", catalog, &missing_watermark)
        .status
        .success());
    assert!(
        !read("file-object-history", catalog, &["--with-format-evidence"])
            .status
            .success()
    );

    declare_format(&[
        "2",
        &location_format["sequence"].as_i64().unwrap().to_string(),
        effective,
        "prefix-format",
        "0",
    ]);
    declare_format(&[
        "3",
        &object_format["sequence"].as_i64().unwrap().to_string(),
        effective,
        "--clear",
    ]);
    let corrected = read("file-object-history", catalog, &with_formats);
    assert!(corrected.status.success());
    let corrected: Value = serde_json::from_slice(&corrected.stdout).unwrap();
    let row = &corrected["result"]["format_comparisons"][1];
    assert_eq!(row["original_location"]["unavailable"], "prefix_sample");
    assert_eq!(row["moved_object"]["unavailable"], "target_withdrawn");
    assert_eq!(
        read("file-object-history-snapshot", catalog, &pinned_formats).stdout,
        typed.stdout
    );

    assign(&[
        "at-another-location",
        "occ.00001",
        "5",
        "3",
        "0",
        "0",
        effective,
    ]);
    let current = read("file-object-history-snapshot", catalog, &selected);
    let new_page = Page::decode(&current.stdout).unwrap();
    let withdrawal = new_page.items[1]
        .membership
        .as_ref()
        .unwrap()
        .moved_object
        .as_ref()
        .unwrap()
        .declaration
        .unwrap();
    assert_eq!(
        (withdrawal.declaration.asset, withdrawal.declaration.prior),
        (0, Some(3))
    );
    assert_eq!(
        read("file-object-history-snapshot", catalog, &pinned).stdout,
        enrolled.stdout
    );
    let mut resume = pinned.to_vec();
    resume.extend_from_slice(&["--after", &after]);
    let later = read("file-object-history-snapshot", catalog, &resume);
    let later = Page::decode(&later.stdout).unwrap();
    assert_eq!(later.items.len(), 2);
    assert_eq!(
        later.items[1]
            .membership
            .as_ref()
            .unwrap()
            .moved_object
            .as_ref()
            .unwrap()
            .declaration
            .unwrap()
            .declaration
            .event,
        4
    );
    for invalid in [
        vec!["--identity-at", effective, "--after", &after],
        vec!["--identity-through", &cutoff],
        vec!["--identity-at", effective, "--identity-through", "99"],
    ] {
        assert!(!read("file-object-history-snapshot", catalog, &invalid)
            .status
            .success());
    }

    let pinned_direct = read("file-object-history", catalog, &pinned);
    let resumed = reopen(&enrolled.stdout);
    assert!(resumed.status.success() && pinned_direct.status.success());
    assert_eq!(resumed.stdout, pinned_direct.stdout);
    query(&["copy", catalog, keys, domain, copied, keys]);
    query(&["verify", copied, keys, domain]);
    assert_eq!(
        read("file-object-history-snapshot", copied, &flags).stdout,
        tail.stdout
    );
    assert_eq!(
        read("file-object-history-snapshot", copied, &pinned).stdout,
        enrolled.stdout
    );
    assert_eq!(
        read("file-object-history-snapshot", copied, &pinned_formats).stdout,
        typed.stdout
    );
}

#[test]
fn reviewed_move_appends_auditable_membership_and_replays_its_original_source() {
    use serde_json::json;
    use std::os::unix::fs::DirBuilderExt;

    let f = Fixture::new();
    let keys = f.keys();
    let catalog = f.0.join("catalog");
    let copy = f.0.join("copy");
    let target = f.0.join("scope");
    for path in [&catalog, &copy, &target] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let keys = keys.to_str().unwrap();
    let catalog = catalog.to_str().unwrap();
    let copy = copy.to_str().unwrap();
    let scope = target.to_str().unwrap();
    let domain = "domain.synthetic";
    let at = "2099-06-02T00:00:00Z";
    let prior_at = "2020-01-01T00:00:00Z";
    let before = target.join("a-CANARY.env");
    fs::write(&before, b"SYNTHETIC-CANARY").unwrap();
    fs::write(target.join("z-stable.env"), []).unwrap();
    let scan = |run| {
        query(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            catalog,
            keys,
            domain,
            run,
            scope,
        ])
    };
    scan("first");
    fs::rename(&before, target.join("m-renamed.env")).unwrap();
    scan("second");
    let candidates = query(&["move-candidates", catalog, keys, domain, "first", "second"]);
    if candidates["page"]["first_tagged"] == 0
        && std::env::var_os("DS_MOVE_EVIDENCE_TEST").is_none()
    {
        assert!(candidates["page"]["items"].as_array().unwrap().is_empty());
        return;
    }
    assert_eq!(candidates["page"]["items"].as_array().unwrap().len(), 1);
    query(&[
        "assign",
        catalog,
        keys,
        domain,
        "first",
        "occ.00000",
        "1",
        "0",
        "7",
        "5",
        prior_at,
    ]);

    let refused = |args: &[&str]| {
        let out = cli(args);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
        assert!(out.stdout.is_empty());
    };
    for (run, occurrence, version, effective) in [
        ("second", "occ.00001", "8", at),
        ("second", "occ.00000", "8", prior_at),
        ("second", "occ.00000", "0", at),
        ("first", "occ.00000", "8", at),
    ] {
        refused(&[
            "assign-move",
            catalog,
            keys,
            domain,
            run,
            occurrence,
            "2",
            "0",
            "1",
            version,
            effective,
        ]);
    }
    let assign = [
        "assign-move",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        "2",
        "0",
        "1",
        "8",
        at,
    ];
    let attempts = std::thread::scope(|scope| {
        let one = scope.spawn(|| cli(&assign));
        let two = scope.spawn(|| cli(&assign));
        [one.join().unwrap(), two.join().unwrap()]
    });
    let expected = json!({"schema_version":1,"sequence":2});
    assert!(attempts.iter().any(|out| out.status.success()));
    for out in attempts {
        if out.status.success() {
            assert!(out.stderr.is_empty());
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
                expected
            );
        } else {
            // Opening while another command has a rollback journal can be refused.
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
            assert!(out.stdout.is_empty());
        }
    }
    assert_eq!(query(&assign), expected);
    let decision = |dir| query(&["identity-at", dir, keys, domain, "second", "occ.00000", at]);
    let view = decision(catalog);
    let declaration = &view["result"]["declaration"];
    assert_eq!(declaration["asset"], 7);
    assert_eq!(declaration["version"], 8);
    assert_eq!(
        declaration["move_basis"],
        json!({
            "source_event":1,"source_run":"first","source_occurrence":"occ.00000"
        })
    );
    assert!(!view.to_string().contains("CANARY"));
    let too_early = query(&[
        "identity-at",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        prior_at,
    ]);
    assert!(too_early["result"]["declaration"].is_null());
    let comparison = query(&[
        "compare-identities",
        catalog,
        keys,
        domain,
        "first",
        "second",
        at,
    ]);
    assert_eq!(comparison["page"]["items"][0]["asset"], 7);
    assert_eq!(
        comparison["page"]["items"][0]["unique_pair"],
        json!({
            "same_recorded_location":false,"same_declared_version":false
        })
    );
    let projected = |dir: &str, through: &str, effective: &str, query_args: &[&str]| {
        let mut args = vec![
            "identity-view",
            dir,
            keys,
            domain,
            "7",
            effective,
            "--through",
            through,
        ];
        args.extend_from_slice(query_args);
        query(&args)
    };
    let lineage = projected(catalog, "2", at, &["lineage", "asset.7"]);
    assert_eq!(lineage["identity_view"]["through"], 2);
    assert_eq!(
        lineage["identity_view"]["members"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        lineage["identity_view"]["members"][1]["move_basis"],
        declaration["move_basis"]
    );
    assert!(lineage["result"]["incomplete_source_coverage"] == true);
    for (node, version) in [
        ("occ.1.00000", "version.7.5"),
        ("occ.2.00000", "version.7.8"),
    ] {
        for id in [node, version] {
            assert!(lineage["result"]["reached"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| { entry["id"] == id && entry["confirmed_path_found"] == false }));
        }
    }
    assert!(lineage["result"]["links"]
        .as_array()
        .unwrap()
        .iter()
        .any(|link| link["relationship_id"] == "membership.occurrence.2"));
    let member = projected(catalog, "2", at, &["identity", "occ.2.00000"]);
    assert_eq!(member["result"]["version"], "version.7.8");
    let previous = projected(catalog, "2", "2099-06-01T00:00:00Z", &["overview"]);
    assert_eq!(
        previous["identity_view"]["members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(previous["result"]["inventory"]["versions"], 1);
    let original = query(&["overview", catalog, keys, domain, "first"]);
    assert_eq!(
        original["result"]["inventory"]["occurrences_without_version"],
        2
    );
    refused(&[
        "identity-view",
        catalog,
        keys,
        domain,
        "7",
        at,
        "lineage",
        "asset.7",
        "--as-of",
        at,
    ]);
    refused(&[
        "assign",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        "2",
        "0",
        "7",
        "8",
        at,
    ]);
    refused(&[
        "assign-move",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        "3",
        "0",
        "1",
        "8",
        at,
    ]);

    query(&[
        "assign",
        catalog,
        keys,
        domain,
        "first",
        "occ.00000",
        "3",
        "1",
        "0",
        "0",
        prior_at,
    ]);
    refused(&[
        "assign-move",
        catalog,
        keys,
        domain,
        "second",
        "occ.00000",
        "4",
        "2",
        "1",
        "9",
        at,
    ]);
    assert_eq!(query(&assign), expected);
    query(&["copy", catalog, keys, domain, copy, keys]);
    query(&["verify", copy, keys, domain]);
    let saved = decision(copy);
    assert_eq!(saved["result"]["declaration"], *declaration);
    assert_eq!(projected(copy, "2", at, &["lineage", "asset.7"]), lineage);
    let current = projected(copy, "3", at, &["overview"]);
    assert_eq!(
        current["identity_view"]["members"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        current["identity_view"]["members"][0]["node"],
        "occ.2.00000"
    );
    let journal = query(&["identity-events", copy, keys, domain, "--through", "2"]);
    assert_eq!(journal["page"]["items"][1], *declaration);
}

#[test]
fn reconcile_scoped_locations_without_leaking_paths_or_promoting_gaps() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let save = |name: &str, opts: &[&str]| {
        let mut args = vec!["--save", db, key, "lab", name, "--summary"];
        args.extend_from_slice(opts);
        run(&args, &[&root]).status.code()
    };
    for file in ["A-CANARY.env", "b.json", "c.json"] {
        fs::write(root.join(file), b"x").unwrap();
    }
    assert_eq!(save("before", &[]), Some(0));
    fs::rename(root.join("A-CANARY.env"), root.join("z.env")).unwrap();
    fs::write(root.join("b.json"), b"xx").unwrap();
    assert_eq!(save("gap", &["--max-entries", "1"]), Some(2));
    assert_eq!(save("after", &[]), Some(0));
    let compare = |a: &str, b: &str, opts: &[&str]| {
        let mut args = vec!["reconcile", db, key, "lab", a, b];
        args.extend_from_slice(opts);
        query(&args)["page"].clone()
    };
    let result = compare("before", "after", &[]);
    let rows = result["items"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    for (row, status) in rows.iter().zip([
        "only_in_first",
        "metadata_changed",
        "metadata_equal",
        "only_in_second",
    ]) {
        assert_eq!(row["status"], status);
    }
    assert_eq!(rows[1]["first"]["occurrence"], "occ.00001");
    assert_eq!(rows[1]["second"]["occurrence"], "occ.00000");
    assert!(rows[0]["second"].is_null() && rows[3]["first"].is_null());
    assert_eq!(result["absence_is_not_proof"], true);
    for s in ["CANARY", "size_bytes", "path_hex", "location_tag", "scope"] {
        assert!(!result.to_string().contains(s));
    }
    for (a, b, status) in [
        ("before", "gap", "unknown_in_second"),
        ("gap", "after", "unknown_in_first"),
    ] {
        let p = compare(a, b, &[]);
        assert_eq!(p["items"].as_array().unwrap().len(), 3);
        assert!(p["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|i| i["status"] == status));
    }
    let one = compare(
        "before",
        "after",
        &["--profile", "dotenv", "--status", "only_in_second"],
    );
    assert_eq!(one["items"].as_array().unwrap().len(), 1);
    assert_eq!(save("shallow", &["--no-recursive"]), Some(0));
    let at = "2099-01-01T00:00:00Z";
    for (occurrence, event) in [("occ.00000", "1"), ("occ.00001", "2"), ("occ.00002", "3")] {
        query(&[
            "assign", db, key, "lab", "before", occurrence, event, "0", "7", "5", at,
        ]);
    }
    let base = ["identity-view", db, key, "lab", "7", at, "--through", "3"];
    let plain = query(&[&base[..], &["impact", "asset.7"]].concat());
    assert!(plain["identity_view"].get("location_comparison").is_none());
    let reviewed = |catalog: &str, target: &str| {
        let output = query(&[
            "identity-view",
            catalog,
            key,
            "lab",
            "7",
            at,
            "--through",
            "3",
            "--compare-locations",
            target,
            "impact",
            "asset.7",
        ]);
        assert_eq!(output["result"], plain["result"]);
        let view = &output["identity_view"];
        assert_eq!(view["location_comparison"]["run"], target);
        assert_eq!(view["location_comparison"]["absence_is_not_proof"], true);
        assert_eq!(view["location_comparison"]["same_path_only"], true);
        let encoded = output.to_string();
        for forbidden in [
            "CANARY",
            "size_bytes",
            "path_hex",
            "location_tag",
            root.to_str().unwrap(),
        ] {
            assert!(!encoded.contains(forbidden));
        }
        output
    };
    let observed = reviewed(db, "after");
    let view = &observed["identity_view"];
    assert_eq!(view["location_comparison"]["complete"], true);
    let rows = view["members"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["location"]["status"], "not_observed");
    assert_eq!(rows[1]["location"]["status"], "reobserved");
    assert_eq!(rows[1]["location"]["same_scope"], true);
    assert_eq!(rows[1]["location"]["metadata_changed"], true);
    assert_eq!(
        rows[1]["location"]["observation"]["occurrence"],
        "occ.00000"
    );
    assert_eq!(rows[2]["location"]["metadata_changed"], false);
    let gap = reviewed(db, "gap");
    assert_eq!(
        gap["identity_view"]["location_comparison"]["complete"],
        false
    );
    assert_eq!(
        gap["identity_view"]["members"][0]["location"]["status"],
        "unknown_partial_coverage"
    );
    let shallow = reviewed(db, "shallow");
    let rows = shallow["identity_view"]["members"].as_array().unwrap();
    assert_eq!(rows[0]["location"]["status"], "different_scope");
    assert_eq!(rows[1]["location"]["status"], "reobserved");
    assert_eq!(rows[1]["location"]["same_scope"], false);
    let same_run = reviewed(db, "before");
    assert_eq!(
        same_run["identity_view"]["members"][0]["location"]["status"],
        "target_not_later"
    );
    let copy = f.0.join("copy");
    fs::DirBuilder::new().mode(0o700).create(&copy).unwrap();
    let copy = copy.to_str().unwrap();
    query(&["copy", db, key, "lab", copy, key]);
    assert_eq!(reviewed(copy, "after"), observed);
    for options in [
        &["--compare-locations", "missing-CANARY"][..],
        &["--compare-locations", "after", "--compare-locations", "gap"],
    ] {
        let out = cli(&[&base[..], options, &["overview"]].concat());
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }

    for args in [
        vec!["after", "before"],
        vec!["after", "shallow"],
        vec!["before", "before"],
        vec!["before", "after", "--after", "39998"],
        vec!["before", "after", "--profile", "CANARY"],
        vec!["before", "after", "--status", "deleted"],
        vec!["before", "after", "--after", "1", "--after", "2"],
    ] {
        let mut command = vec!["reconcile", db, key, "lab"];
        command.extend(args);
        let out = cli(&command);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
    for i in 0..103 {
        fs::write(root.join(format!("{i}.json")), b"").unwrap();
    }
    assert_eq!(save("wide", &[]), Some(0));
    let first = compare("after", "wide", &["--status", "only_in_second"]);
    assert_eq!(first["items"].as_array().unwrap().len(), 100);
    let cursor = first["next_after"].as_u64().unwrap().to_string();
    let rest = compare(
        "after",
        "wide",
        &["--status", "only_in_second", "--after", &cursor],
    );
    assert!(rest["next_after"].is_null());
    assert_eq!(rest["items"].as_array().unwrap().len(), 3);
    assert_eq!(rest["items"][0]["second"]["occurrence"], "occ.00100");
}

#[test]
fn compares_declared_identities_across_renames_and_replays_pages() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    let f = Fixture::new();
    let keys = f.keys();
    let [dir, root, wide] = ["db", "scope", "wide"].map(|p| f.0.join(p));
    for d in [&dir, &root, &wide] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let at = "2026-03-01T00:00:00Z";
    let after_at = "2026-04-01T00:00:00Z";
    let save = |id, source: &Path, opts: &[&str]| {
        let mut args = vec!["--summary", "--save", db, key, "lab", id];
        args.extend_from_slice(opts);
        run(&args, &[source]).status.code()
    };
    for name in ["a-CANARY.env", "b.env", "c.json", "d.json"] {
        fs::write(root.join(name), b"synthetic").unwrap();
    }
    assert_eq!(save("before", &root, &[]), Some(0));
    fs::rename(root.join("a-CANARY.env"), root.join("z-CANARY.env")).unwrap();
    assert_eq!(save("after", &root, &[]), Some(0));
    assert_eq!(save("gap", &root, &["--max-entries", "1"]), Some(2));
    let assign = |run, ordinal, event: u32, prior: u32, asset: u32, version: u32, time| {
        let result = cli(&[
            "assign",
            db,
            key,
            "lab",
            run,
            &format!("occ.{ordinal:05}"),
            &event.to_string(),
            &prior.to_string(),
            &asset.to_string(),
            &version.to_string(),
            time,
        ]);
        assert!(result.status.success(), "{:?}", result.stderr);
    };
    for (run, ordinal, event, asset, version) in [
        ("before", 0, 1, 7, 5),
        ("before", 1, 2, 10, 1),
        ("before", 2, 3, 20, 1),
        ("before", 3, 4, 30, 4),
        ("after", 3, 5, 7, 5),
        ("after", 0, 6, 10, 2),
        ("after", 1, 7, 20, 1),
        ("after", 2, 8, 20, 1),
    ] {
        assign(run, ordinal, event, 0, asset, version, at);
    }
    let compare = |first, second, time, flags: &[&str]| {
        let mut args = vec!["compare-identities", db, key, "lab", first, second, time];
        args.extend_from_slice(flags);
        query(&args)["page"].clone()
    };
    let lookup = |run, occurrence, time, flags: &[&str]| {
        let mut args = vec!["identity-at", db, key, "lab", run, occurrence, time];
        args.extend_from_slice(flags);
        query(&args)["result"].clone()
    };
    let original = compare("before", "after", at, &[]);
    assert!(lookup("after", "occ.00003", at, &["--through", "4"])["declaration"].is_null());
    let linked = lookup("after", "occ.00003", at, &[]);
    assert_eq!(linked["declaration"]["asset"], 7);
    assert_eq!(linked["declaration"]["version"], 5);
    assert_eq!(linked["declaration"]["event"], 5);
    assert_eq!(linked["incomplete_source_coverage"], false);
    assert_eq!(original["through"], 8);
    assert_eq!(original["declarations_only"], true);
    assert_eq!(original["absence_is_not_proof"], true);
    for marker in [
        "CANARY",
        "path_hex",
        "location_tag",
        "size_bytes",
        "scope_tag",
    ] {
        assert!(!original.to_string().contains(marker));
    }
    let groups = original["items"].as_array().unwrap();
    assert_eq!(groups.len(), 4);
    assert_eq!(groups[0]["asset"], 7);
    assert_eq!(groups[0]["first"]["examples"][0]["occurrence"], "occ.00000");
    assert_eq!(
        groups[0]["second"]["examples"][0]["occurrence"],
        "occ.00003"
    );
    assert_eq!(groups[0]["second"]["examples"][0]["event"], 5);
    assert_eq!(
        groups[0]["unique_pair"],
        serde_json::json!({"same_recorded_location":false,"same_declared_version":true})
    );
    assert_eq!(
        groups[1]["unique_pair"],
        serde_json::json!({"same_recorded_location":true,"same_declared_version":false})
    );
    assert_eq!(groups[2]["second"]["total"], 2);
    assert!(groups[2]["unique_pair"].is_null());
    assert_eq!(groups[3]["second"]["total"], 0);
    assert!(groups[3]["unique_pair"].is_null());
    let gap = compare("before", "gap", at, &[]);
    assert_eq!(gap["first_complete"], true);
    assert_eq!(gap["second_complete"], false);
    assert_eq!(gap["items"][0]["second"]["total"], 0);
    assert!(gap["items"][0]["unique_pair"].is_null());

    assign("before", 0, 9, 1, 11, 5, after_at);
    assert_eq!(compare("before", "after", at, &[])["items"][0], groups[0]);
    assert_eq!(
        compare("before", "after", after_at, &[])["items"][0]["first"]["total"],
        0
    );
    assign("after", 3, 10, 5, 0, 0, at);
    assert_eq!(
        compare("before", "after", at, &[])["items"][0]["second"]["total"],
        0
    );
    let withdrawn = lookup("after", "occ.00003", at, &[]);
    assert_eq!(withdrawn["declaration"]["event"], 10);
    assert!(withdrawn["declaration"]["asset"].is_null());
    assert!(withdrawn["declaration"]["version"].is_null());
    assert_eq!(
        lookup("after", "occ.00003", at, &["--through", "8"]),
        linked
    );
    assert_eq!(
        compare("before", "after", at, &["--through", "8"]),
        original
    );

    for i in 0..112 {
        fs::write(wide.join(format!("CANARY-{i:03}.env")), b"").unwrap();
    }
    assert_eq!(save("wide", &wide, &[]), Some(0));
    for i in 0..112 {
        assign(
            "wide",
            i,
            100 + i,
            0,
            if i < 102 { 100 + i } else { 500 },
            1,
            at,
        );
    }
    let first_page = compare("before", "wide", at, &[]);
    assert_eq!(first_page["items"].as_array().unwrap().len(), 100);
    assert_eq!(first_page["next_after"], 195);
    let through = first_page["through"].as_u64().unwrap().to_string();
    assign("wide", 100, 999, 200, 999, 1, at);
    let remaining = compare(
        "before",
        "wide",
        at,
        &["--after", "195", "--through", &through],
    );
    let groups = remaining["items"].as_array().unwrap();
    assert_eq!(
        groups
            .iter()
            .map(|item| item["asset"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [196, 197, 198, 199, 200, 201, 500]
    );
    assert!(remaining["next_after"].is_null());
    assert_eq!(groups[6]["second"]["total"], 10);
    assert_eq!(groups[6]["second"]["truncated"], true);
    assert_eq!(groups[6]["second"]["examples"].as_array().unwrap().len(), 8);

    let reopen = |snapshot: &serde_json::Value| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .arg("from-capture-comparison")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(snapshot.to_string().as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    for page in [original, gap, first_page, remaining] {
        let response = serde_json::json!({"schema_version":1,"page":page});
        let out = reopen(&response);
        assert!(out.status.success(), "{:?}", out.stderr);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap(),
            response
        );
    }
    let mut invalid = query(&["compare-identities", db, key, "lab", "before", "after", at]);
    invalid["page"]["items"][0]["path"] = serde_json::json!("CANARY");
    let out = reopen(&invalid);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("CANARY"));
    assert_eq!(cli(&["from-capture-comparison"]).status.code(), Some(1));

    for bad in [
        vec!["after", "before", at],
        vec!["before", "before", at],
        vec!["before", "after", "bad-date"],
        vec!["before", "after", at, "--through", "99999"],
        vec!["before", "after", at, "--after", "1", "--after", "2"],
    ] {
        let mut args = vec!["compare-identities", db, key, "lab"];
        args.extend(bad);
        let result = cli(&args);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
    for bad in [
        vec!["after", "occ.00004", at],
        vec!["after", "occ.00003", at, "--through", "-1"],
        vec!["after", "occ.00003", at, "--through", "3", "extra"],
    ] {
        let mut args = vec!["identity-at", db, key, "lab"];
        args.extend(bad);
        let result = cli(&args);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn guarded_snapshot_reader_handles_maximum_graph_and_rejects_overflow() {
    use std::{io::Write, process::Stdio};
    let n = ds_domain::snapshot::MAX_PROFILES;
    let request = |count: usize| {
        let value = serde_json::json!({"schema_version":1,
        "started_ns":1700000000000000000i64,"completed_ns":1700000000001000000i64,
        "profiles":vec!["structured-config";count],"summary":{
            "schema_version":1,"profile_registry_version":2,"mode":"metadata_summary",
            "visited":count,"regular_file_visits":count,"unmatched_regular_file_visits":0,
            "unique_candidates":count,"skipped":{},"complete_within_requested_scope":true,"content_examined":false
        }});
        serde_json::to_vec(&value).unwrap()
    };
    let invoke = |data: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
            .args(["from-snapshot", "catalog"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(data);
        child.wait_with_output().unwrap()
    };
    let ok = invoke(&request(n));
    assert!(
        ok.status.success(),
        "status {:?} {}",
        ok.status,
        String::from_utf8_lossy(&ok.stderr)
    );
    let out: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(
        out["result"]["page"]["items"].as_array().unwrap().len(),
        100
    );
    let mut oversized = request(1);
    oversized.resize(ds_domain::snapshot::MAX_BYTES + 1, b' ');
    for payload in [request(n + 1), oversized] {
        let out = invoke(&payload);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"query_failed\"}\n");
    }
}

#[test]
fn overview_summarizes_one_snapshot_with_closed_labels() {
    use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};
    let demo = query(&["demo", "overview"]);
    assert_eq!(demo["synthetic"], true);
    let g = &demo["result"];
    assert_eq!(g["inventory"]["versions"], 5);
    assert_eq!(g["inventory"]["assets"], 4);
    assert_eq!(g["inventory"]["occurrences_without_version"], 0);
    assert_eq!(
        g["relationships"],
        serde_json::json!({"confirmed":3,"declared":5,"inferred":1,"unknown":0})
    );
    assert_eq!(g["runs"]["partial"], 1);
    assert_eq!(g["incomplete_source_coverage"], true);
    assert!(!demo.to_string().contains("asset.a"));
    assert!(!cli(&["demo", "overview", "extra"]).status.success());
    let f = Fixture::new();
    let keys = f.keys();
    let dir = f.0.join("db");
    let root = f.0.join("scope");
    for d in [&dir, &root] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    for name in ["CANARY.json", "CANARY.env", "also.env", "other.unknown"] {
        fs::write(root.join(name), b"").unwrap();
    }
    let (db, key, domain) = (
        dir.to_str().unwrap(),
        keys.to_str().unwrap(),
        "domain.synthetic",
    );
    assert!(
        run(&["--summary", "--save", db, key, domain, "first"], &[&root])
            .status
            .success()
    );
    let stored = query(&["overview", db, key, domain, "first"]);
    assert_eq!(
        stored["result"]["filename_profiles"],
        serde_json::json!({"dotenv":2,"structured-config":1})
    );
    assert_eq!(
        stored["result"]["inventory"]["occurrences_without_version"],
        4
    );
    assert_eq!(stored["result"]["unprofiled_occurrences"], 1);
    assert_eq!(stored["result"]["runs"]["complete"], 1);
    for marker in [
        "CANARY",
        "domain.synthetic",
        "occ.",
        "path_hex",
        "size_bytes",
        "location_tag",
    ] {
        assert!(!stored.to_string().contains(marker));
    }
    let wire = cli(&["snapshot", db, key, domain, "first"]);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(["from-snapshot", "overview"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin.take().unwrap().write_all(&wire.stdout).unwrap();
    let other = cmd.wait_with_output().unwrap();
    assert!(other.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&other.stdout).unwrap(),
        stored
    );
}

#[test]
fn explicit_identity_across_runs_and_corrections() {
    use std::os::unix::fs::DirBuilderExt;
    let f = Fixture::new();
    let keys = f.keys();
    let [dir, root, backup] = ["db", "scope", "copy"].map(|p| f.0.join(p));
    for d in [&dir, &root, &backup] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let (db, key) = (dir.to_str().unwrap(), keys.to_str().unwrap());
    let file = root.join("SYNTHETIC-CANARY.env");
    fs::write(&file, b"synthetic").unwrap();
    let save = |id: &str| run(&["--summary", "--save", db, key, "lab", id], &[&root]);
    save("r1");
    fs::rename(&file, root.join("renamed")).unwrap();
    save("unknown");
    fs::rename(root.join("renamed"), root.join("renamed.env")).unwrap();
    save("r2");
    let at = "2026-03-01T00:00:00Z";
    let earlier = "2026-02-01T00:00:00Z";
    let add = |r: &str, id: &str, p: &str, a: &str, v: &str, t: &str| {
        cli(&["assign", db, key, "lab", r, "occ.00000", id, p, a, v, t])
            .status
            .success()
    };
    let members = |a: &str| {
        query(&["members", db, key, "lab", a, at])["page"]["items"]
            .as_array()
            .unwrap()
            .clone()
    };
    assert!(add("r1", "1", "0", "7", "5", at));
    assert!(add("r1", "1", "0", "7", "5", at));
    assert_eq!(members("7").len(), 1);
    let decision = query(&["identity-at", db, key, "lab", "unknown", "occ.00000", at]);
    assert_eq!(decision["result"]["occurrence"], "occ.00000");
    assert!(decision["result"]["declaration"].is_null());
    assert!(!cli(&[
        "assign",
        db,
        key,
        "lab",
        "unknown",
        "occ.00001",
        "2",
        "0",
        "7",
        "5",
        at,
    ])
    .status
    .success());
    assert!(add("r2", "2", "0", "7", "5", at));
    assert_eq!(members("7").len(), 2);
    assert!(!add("r2", "2", "0", "7", "6", at));
    assert!(!add("r2", "3", "1", "8", "5", at));
    assert!(!add("r2", "3", "2", "8", "0", at));
    assert!(add("r2", "3", "2", "8", "6", earlier));
    assert_eq!(members("7").len(), 1);
    assert_eq!(members("8")[0]["version"], 6);
    assert_eq!(
        query(&["members", db, key, "lab", "7", at, "--through", "2"])["page"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(add("r2", "4", "3", "0", "0", at));
    assert!(members("8").is_empty());
    assert_eq!(
        query(&["members", db, key, "lab", "8", earlier])["page"]["items"][0]["event"],
        3
    );
    let log = query(&["identity-events", db, key, "lab"]);
    assert_eq!(log["page"]["through"], 4);
    assert!(!log.to_string().contains("CANARY"));
    assert!(!cli(&["identity-events", db, key, "other"]).status.success());
    assert!(
        !cli(&["members", db, key, "lab", "7", at, "--through", "5"])
            .status
            .success()
    );
    query(&["verify", db, key, "lab"]);
    let dest = backup.to_str().unwrap();
    query(&["copy", db, key, "lab", dest, key]);
    assert_eq!(query(&["identity-events", dest, key, "lab"]), log);
}

#[test]
fn impact_endpoints_share_one_knowledge_horizon() {
    let a = "2025-12-31T23:59:59Z";
    let b = "2026-01-01T00:00:00Z";
    let diff = query(&["demo", "impact-diff", "asset.a", a, b]);
    let result = &diff["result"];
    assert_eq!(result["gained"], serde_json::json!(["workload.demo"]));
    assert_eq!(result["known_at"], b);
    assert_eq!(
        result["after"],
        query(&["demo", "impact", "asset.a", "--as-of", b])["result"]
    );
    assert_eq!(
        result["before"],
        query(&["demo", "impact", "asset.a", "--as-of", b, "--known-at", a])["result"]
    );
    assert_eq!(
        query(&["demo", "impact-diff", "asset.a", a, b, "--known-at", a])["result"]["gained"],
        serde_json::json!([])
    );
    for args in [
        vec!["impact-diff", "asset.a", b, a],
        vec!["impact", "asset.a", "--known-at", a],
        vec![
            "impact",
            "asset.a",
            "--as-of",
            a,
            "--known-at",
            "synthetic-invalid",
        ],
    ] {
        let output = cli(&[&["demo"][..], &args].concat());
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-invalid"));
    }
}
