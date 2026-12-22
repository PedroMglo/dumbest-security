use super::{cli, Fixture};
use ds_domain::formats::{lineage::FormatLineage, occurrence_review::Page};
use ds_domain::snapshot::{Profile, Snapshot};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-03-01T00:00:00Z";

fn pipe(args: &[&str], input: &[u8]) -> Output {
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
    assert!(!std::str::from_utf8(&output.stdout)
        .unwrap()
        .contains("CANARY"));
    output.stdout
}

#[test]
fn vpn_filename_routing_preserves_old_captures_and_checks_content_independently() {
    let fixture = Fixture::new();
    let sources = fixture.0.join("sources");
    let catalog = fixture.0.join("catalog");
    let keys_path = fixture.keys();
    fs::DirBuilder::new().mode(0o700).create(&catalog).unwrap();
    let openvpn = "client\nremote vpn-CANARY.invalid\nca authority-CANARY.crt\nauth-user-pass\n";
    let wireguard = format!(
        "[Interface]\nPrivateKey = PRIVATECANARY{}=\n",
        "A".repeat(30)
    );
    for (name, value) in [
        ("elsewhere.conf", openvpn),
        ("openvpn/client/office.CONF", openvpn),
        ("openvpn/server/misleading.conf", r#"{"token":"CANARY"}"#),
        ("wireguard/office.conf", wireguard.as_str()),
    ] {
        let path = sources.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, value).unwrap();
    }
    let [base, db, keys] = [&sources, &catalog, &keys_path].map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    for (run, flags) in [
        ("legacy", &["--profile-registry", "5"][..]),
        ("current", &["--profile-registry", "6"][..]),
    ] {
        let output = accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence"][..],
            flags,
            &["--save"],
            &scope,
            &[run, "--", base],
        ]
        .concat()));
        let summary: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(summary["unique_candidates"], 4);
        assert_eq!(summary["content_examined"], false);
    }
    let scan = |run| {
        Snapshot::decode(&accepted(
            cli(&[&["snapshot"][..], &scope, &[run]].concat()),
        ))
        .unwrap()
    };
    let old = scan("legacy");
    assert_eq!(old.summary().profile_registry_version, 5);
    assert!((0..4).all(|ordinal| old.profile_at(ordinal) == Some(Profile::StructuredConfig)));
    let current = scan("current");
    assert_eq!(current.summary().profile_registry_version, 6);
    assert_eq!(current.profile_at(0), Some(Profile::StructuredConfig));
    assert!((1..4).all(|ordinal| current.profile_at(ordinal) == Some(Profile::VpnConfig)));
    accepted(cli(&[
        &["observe-pending-formats"][..],
        &scope,
        &[
            "current",
            AT,
            "vpn-observation",
            "--all",
            "--profile",
            "vpn-config",
            "--",
            base,
        ],
    ]
    .concat()));
    fs::rename(&sources, fixture.0.join("moved")).unwrap();
    let review = |evidence| {
        let output = accepted(cli(&[
            &["review-occurrence-formats"][..],
            &scope,
            &["current", "--profile", "vpn-config", "--evidence", evidence],
        ]
        .concat()));
        let result = Page::decode(&output).unwrap();
        assert_eq!(result.profile_coverage().unwrap().observed, 3);
        result
            .items
            .iter()
            .map(|row| row.position.ordinal)
            .collect::<Vec<_>>()
    };
    assert_eq!(review("openvpn-config"), [1]);
    assert_eq!(review("json-object"), [2]);
    assert_eq!(review("wireguard-config"), [3]);
    assert_eq!(scan("legacy"), old);
    accepted(cli(&[&["verify"][..], &scope].concat()));
}

#[test]
fn openvpn_replays_selected_files_and_embedded_roles_after_moving_sources() {
    let sandbox = Fixture::new();
    let directory = sandbox.0.join("sources");
    let catalog = sandbox.0.join("catalog");
    let keys = sandbox.keys();
    for path in [&directory, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let files = ["00-config-CANARY", "01 certificate CANARY", "02-key-CANARY"]
        .map(|name| directory.join(name));
    let [base, db, keys] = [&directory, &catalog, &keys].map(|path| path.to_str().unwrap());
    let [config, certificate, key] = files.each_ref().map(|path| path.to_str().unwrap());
    let raw = format!(
        concat!(
            "client\nremote vpn-CANARY.invalid\nca '01 certificate CANARY'\n",
            "key ${{PRIVATE_CANARY}}\nauth-user-pass\ndh none\n",
            "crl-verify revocations-CANARY dir\n",
            "<key>\nSYNTHETIC-CANARY\ncert ignored-CANARY\n</key>\n",
            "<connection>\nremote gateway-canary.invalid\ntls-auth {key} 1\n</connection>\n",
            "<connection>\ntls-crypt-v2 elsewhere-CANARY allow-noncookie\n</connection>\n"
        ),
        key = key
    );
    fs::write(config, &raw).unwrap();
    let public =
        rcgen::generate_simple_self_signed(vec!["openvpn-fixture.invalid".into()]).unwrap();
    fs::write(certificate, public.cert.der()).unwrap();
    fs::write(key, b"SYNTHETIC-KEY-CANARY").unwrap();
    let detection: Value = serde_json::from_slice(&accepted(cli(&[
        "synthetic-format-file",
        config,
        "--snapshot",
        AT,
    ])))
    .unwrap();
    assert_eq!(detection["samples"], json!([["open_vpn_config", true]]));
    let snapshot = accepted(cli(&[
        "synthetic-openvpn-lineage",
        AT,
        "--base",
        base,
        config,
        "--",
        certificate,
        key,
    ]));
    let projected: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(projected["schema_version"], 51);
    let expected = json!({
        "has_includes":false,"has_working_directory":false,"connections":2,
        "declarations":[
            {"role":"ca_certificate","material":{"kind":"file","reference":{"status":"selected","occurrence":1}}},
            {"role":"private_key","material":{"kind":"file","reference":{"status":"deferred"}}},
            {"role":"user_password","material":{"kind":"prompt"}},
            {"role":"dh_parameters","material":{"kind":"disabled"}},
            {"role":"revocation_list","material":{"kind":"file","reference":{"status":"deferred"}}},
            {"role":"private_key","material":{"kind":"inline","present":true}},
            {"role":"tls_auth","connection":1,"material":{"kind":"file","reference":{"status":"selected","occurrence":2}}},
            {"role":"tls_crypt_v2","connection":2,"material":{"kind":"file","reference":{"status":"unselected"}}}
        ]
    });
    assert_eq!(projected["openvpn_files"], expected);
    let domain = "domain.synthetic";
    // The dedicated reader also approves a larger configuration at its saved version.
    fs::write(config, format!("{raw}# {}\n", "x".repeat(9000))).unwrap();
    fs::write(
        directory.join("03-unrelated-CANARY"),
        b"synthetic unrelated file",
    )
    .unwrap();
    accepted(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        domain,
        "capture",
        "--",
        base,
    ]));
    let report = accepted(cli(&[
        "observe-occurrence-openvpn-lineage",
        db,
        keys,
        domain,
        "capture",
        AT,
        "--base",
        base,
        "--",
        "occ.00000",
        config,
        "occ.00001",
        certificate,
        "occ.00002",
        key,
    ]));
    let wire: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(wire["schema_version"], 52);
    assert_eq!(wire["recorded_sources"]["ordinals"], json!([0, 1, 2]));
    assert_eq!(wire["openvpn_files"], expected);
    let base_report = accepted(pipe(&["from-format-lineage", "snapshot"], &report));
    accepted(pipe(
        &["put-format", db, keys, domain, "review"],
        &base_report,
    ));
    accepted(pipe(
        &["put-format-lineage", db, keys, domain, "review"],
        &report,
    ));
    fs::rename(&directory, sandbox.0.join("moved")).unwrap();
    let reopened = accepted(cli(&["get-format-lineage", db, keys, domain, "review"]));
    assert_eq!(serde_json::from_slice::<Value>(&reopened).unwrap(), wire);
    let impact: Value = serde_json::from_slice(&accepted(pipe(
        &["from-format-lineage", "impact", "sample.02"],
        &reopened,
    )))
    .unwrap();
    let workloads = impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|row| row["id"].as_str().filter(|id| id.starts_with("workload.")))
        .collect::<Vec<_>>();
    assert_eq!(workloads, ["workload.2"]);
    for (field, invalid) in [
        ("/format/rule_version", json!(76)),
        ("/openvpn_files/connections", json!(0)),
        ("/openvpn_files/declarations/7/role", json!("private_key")),
        (
            "/openvpn_files/declarations/5/material/present",
            json!(false),
        ),
        (
            "/openvpn_files/declarations/0/material/reference/occurrence",
            json!(0),
        ),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let early = "2099-02-28T00:00:00Z";
    let late = "2099-03-03T00:00:00Z";
    let declared = serde_json::to_vec(&json!([
        {"occurrence":0,"workload":7,"observed_ns":ns(AT),"valid_from_ns":ns(early)},
        {"occurrence":0,"workload":12,"observed_ns":ns(late),"valid_from_ns":ns(early)},
        {"occurrence":1,"workload":11,"observed_ns":ns(AT),"valid_from_ns":ns(early)},
        {"occurrence":2,"workload":9,"observed_ns":ns(AT),"valid_from_ns":ns(early)},
        {"occurrence":3,"workload":99,"observed_ns":ns(AT),"valid_from_ns":ns(early)}
    ]))
    .unwrap();
    let attachment = accepted(pipe(
        &["lineage-snapshot", db, keys, domain, "capture"],
        &declared,
    ));
    accepted(pipe(
        &["put-lineage-with-receipt", db, keys, domain, "capture"],
        &attachment,
    ));
    let review = |effective_at, known_at, through| {
        let request = json!({
            "schema_version":1,
            "effective_at":effective_at,
            "known_at":known_at,
            "references_through":through,
        });
        accepted(pipe(
            &[
                "review-openvpn-workloads",
                db,
                keys,
                domain,
                "review",
                "--snapshot",
            ],
            &serde_json::to_vec(&request).unwrap(),
        ))
    };
    let consumers = |review: &[u8], target| {
        let impact = accepted(pipe(
            &["from-openvpn-workload-review", "impact", target],
            review,
        ));
        let result: Value = serde_json::from_slice(&impact).unwrap();
        result["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                row["id"]
                    .as_str()?
                    .strip_prefix("workload.consumer.")?
                    .parse::<u16>()
                    .ok()
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let current = review(late, AT, 1);
    let report: Value =
        serde_json::from_slice(&accepted(pipe(&["from-openvpn-workload-review"], &current)))
            .unwrap();
    assert_eq!(report["result"]["reference_coverage"]["receipt"], 1);
    assert_eq!(report["result"]["files"].as_array().unwrap().len(), 3);
    assert_eq!(report["result"]["files"][0]["declared_after_known_at"], 1);
    assert_eq!(
        report["result"]["files"][2]["settings"],
        json!([{"connection":1,"declaration":7,"role":"tls_auth"}])
    );
    assert_eq!(consumers(&current, "sample.02"), [7, 9].into());
    assert_eq!(
        consumers(&review(late, late, 1), "sample.02"),
        [7, 9, 12].into()
    );
    assert_eq!(consumers(&review(early, AT, 1), "sample.02"), [9].into());
    assert!(consumers(&review(late, AT, 0), "sample.02").is_empty());
    let mut unpinned: Value = serde_json::from_slice(&current).unwrap();
    unpinned["references_through"] = json!(0);
    assert_eq!(
        pipe(
            &["from-openvpn-workload-review"],
            &serde_json::to_vec(&unpinned).unwrap(),
        )
        .status
        .code(),
        Some(1)
    );
}

#[test]
fn openvpn_relative_references_require_an_explicit_unambiguous_base() {
    let sandbox = Fixture::new();
    let config = sandbox.0.join("config-CANARY");
    let key = sandbox.0.join("key-CANARY");
    fs::write(&key, b"SYNTHETIC-KEY-CANARY").unwrap();
    let [base, config, key] = [&sandbox.0, &config, &key].map(|path| path.to_str().unwrap());
    for (directive, field) in [
        ("config other-CANARY", "has_includes"),
        ("cd path-CANARY", "has_working_directory"),
    ] {
        fs::write(
            config,
            format!("client\n{directive}\nkey key-CANARY\ncert '{key}'\n"),
        )
        .unwrap();
        let report: Value = serde_json::from_slice(&accepted(cli(&[
            "synthetic-openvpn-lineage",
            AT,
            "--base",
            base,
            config,
            "--",
            key,
        ])))
        .unwrap();
        let coverage = &report["openvpn_files"];
        assert_eq!(coverage[field], true);
        assert_eq!(
            coverage["declarations"][0]["material"]["reference"]["status"],
            "deferred"
        );
        assert_eq!(
            coverage["declarations"][1]["material"]["reference"]["status"],
            "selected"
        );
    }
    for invalid in [
        "ca example-CANARY\nkey example-CANARY\n",
        "client\n<key>\nEXAMPLE-CANARY\n",
        "client\n<connection>\nca example-CANARY\n</connection>\n",
    ] {
        fs::write(config, invalid).unwrap();
        let response = cli(&[
            "synthetic-openvpn-lineage",
            AT,
            "--base",
            base,
            config,
            "--",
            key,
        ]);
        assert_eq!(response.status.code(), Some(1));
        assert!(response.stdout.is_empty());
    }
}
