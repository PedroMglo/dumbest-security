use super::{cli, Fixture};
use ds_domain::{
    formats::{
        lineage::{networkmanager_workloads::Review, FormatLineage},
        occurrence_review::Page,
        FormatSnapshot,
    },
    snapshot::{Profile, Snapshot},
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

const AT: &str = "2099-03-01T00:00:00Z";
const DOMAIN: &str = "domain.synthetic";
const CONNECTION: &str =
    "[connection]\nid=PROFILE-CANARY\nuuid=db4ec669-dc38-4ce8-84cf-c648347ca62b\n";

#[path = "networkmanager_comparison.rs"]
mod comparison;

fn replay(args: &[&str], input: &[u8]) -> Vec<u8> {
    let output = pipe(args, input);
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    output.stdout
}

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

#[test]
fn networkmanager_filename_profile_selects_candidates_from_the_bound_registry() {
    let fixture = Fixture::new();
    let sources = fixture.0.join("sources");
    let catalog = fixture.0.join("catalog");
    let keys_path = fixture.keys();
    for path in [&sources, &catalog] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let profile = format!("{CONNECTION}type=wifi\n[wifi-security]\npsk=SYNTHETIC-CANARY\n");
    for (name, value) in [
        ("00-actual.NMCONNECTION", profile.as_str()),
        ("01-wrong.nmconnection", r#"{"token":"SYNTHETIC-CANARY"}"#),
        ("02-extensionless", profile.as_str()),
        ("03-backup.nmconnection.bak", profile.as_str()),
    ] {
        fs::write(sources.join(name), value).unwrap();
    }
    let [base, db, keys] = [&sources, &catalog, &keys_path].map(|path| path.to_str().unwrap());
    let scope = [db, keys, DOMAIN];
    let capture = |run, flags: &[&str]| {
        let output = cli(&[
            &["scan", "--summary", "--record-move-evidence"][..],
            flags,
            &["--save"],
            &scope,
            &[run, "--", base],
        ]
        .concat());
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(summary["unique_candidates"], 4);
        assert_eq!(summary["content_examined"], false);
    };
    let snapshot = |run| {
        let output = cli(&[&["snapshot"][..], &scope, &[run]].concat());
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        Snapshot::decode(&output.stdout).unwrap()
    };
    capture("legacy", &["--profile-registry", "6"]);
    let old = snapshot("legacy");
    capture("current", &["--profile-registry", "7"]);
    let current = snapshot("current");
    let profile_label = Profile::NetworkManagerConnection.label();
    assert_eq!(old.summary().profile_registry_version, 6);
    assert_eq!(current.summary().profile_registry_version, 7);
    for position in 0..=1 {
        assert_eq!(old.profile_at(position), Some(Profile::UnprofiledFile));
        assert_eq!(
            current.profile_at(position),
            Some(Profile::NetworkManagerConnection)
        );
    }
    assert_eq!(current.profile_at(2), Some(Profile::UnprofiledFile));
    assert_eq!(current.profile_at(3), Some(Profile::Archive));
    let legacy_review = cli(&[
        &["review-occurrence-formats"][..],
        &scope,
        &["legacy", "--profile", profile_label],
    ]
    .concat());
    assert!(
        legacy_review.status.success() && legacy_review.stderr.is_empty(),
        "{legacy_review:?}"
    );
    let legacy_review = Page::decode(&legacy_review.stdout).unwrap();
    assert!(legacy_review.items.is_empty());
    assert_eq!(legacy_review.profile_coverage().unwrap().observed, 0);
    let observed = cli(&[
        &["observe-pending-formats"][..],
        &scope,
        &[
            "current",
            AT,
            "nm-observation",
            "--all",
            "--profile",
            profile_label,
            "--",
            base,
        ],
    ]
    .concat());
    assert!(
        observed.status.success() && observed.stderr.is_empty(),
        "{observed:?}"
    );
    for (evidence, expected) in [("networkmanager-keyfile", 0), ("json-object", 1)] {
        let output = cli(&[
            &["review-occurrence-formats"][..],
            &scope,
            &[
                "current",
                "--profile",
                profile_label,
                "--evidence",
                evidence,
            ],
        ]
        .concat());
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let review = Page::decode(&output.stdout).unwrap();
        assert_eq!(review.profile_coverage().unwrap().observed, 2);
        assert_eq!(review.items.len(), 1);
        assert_eq!(review.items[0].position.ordinal, expected);
    }
    assert_eq!(snapshot("legacy"), old);
    let file = sources.join("00-actual.NMCONNECTION");
    let report = cli(&[
        "synthetic-format-files",
        AT,
        "--profile-registry",
        "7",
        "--",
        file.to_str().unwrap(),
    ]);
    assert!(
        report.status.success() && report.stderr.is_empty(),
        "{report:?}"
    );
    let mut format: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(format["filename"]["registry_version"], 7);
    assert_eq!(format["filename"]["profiles"], json!([profile_label]));
    format["filename"]["registry_version"] = json!(6);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&format).unwrap()).is_none());
}

#[test]
fn networkmanager_restores_redacted_static_references_from_recorded_occurrences() {
    let fixture = Fixture::new();
    let sources = fixture.0.join("sources");
    let db = fixture.0.join("catalog");
    let keys = fixture.keys();
    for path in [&sources, &db] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let files = [
        "00-profile-CANARY",
        "01-ca-CANARY",
        "02-key-CANARY",
        "03-unrelated-CANARY",
    ]
    .map(|name| sources.join(name));
    let [profile, ca, key, unrelated] = files.each_ref().map(|path| path.to_str().unwrap());
    let [sources, db, keys] = [&sources, &db, &keys].map(|path| path.to_str().unwrap());
    let raw = format!(
        "{CONNECTION}type=vpn\n\
         [vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn\nca={ca}\nkey={key}\n\
         cert=relative-CANARY.pem\nstatic-key=file://remote.invalid/path\n\
         [vpn-secrets]\npassword=SYNTHETIC-CANARY\ncert-pass=\n\
         [802-1x]\nsystem-ca-certs=true\nca-cert=file://{ca}\n\
         client-cert=pkcs11:object=TOKEN-CANARY\nprivate-key=data:;base64,U1lOVEhFVElD\n\
         phase2-ca-cert=/outside-CANARY.pem\nphase2-private-key={sources}/../outside-CANARY.pem\n"
    );
    fs::write(profile, raw).unwrap();
    for path in [ca, key, unrelated] {
        fs::write(path, "SYNTHETIC-CANARY").unwrap();
    }
    let detection = cli(&["synthetic-format-file", profile, "--snapshot", AT]);
    assert_eq!(
        serde_json::from_slice::<Value>(&detection.stdout).unwrap()["samples"],
        json!([["network_manager_keyfile", true]])
    );
    let selection = cli(&[
        "synthetic-networkmanager-lineage",
        AT,
        profile,
        "--",
        ca,
        key,
        unrelated,
    ]);
    assert!(
        selection.status.success() && selection.stderr.is_empty(),
        "{selection:?}"
    );
    let standalone: Value = serde_json::from_slice(&selection.stdout).unwrap();
    assert_eq!(standalone["schema_version"], 53);
    let files = json!({
        "system_ca_certificates": true,
        "has_inline_credentials": true,
        "has_empty_credentials": true,
        "declarations": [
            {"role":"eap_ca","material":{"kind":"file","reference":{"status":"selected","occurrence":1}}},
            {"role":"eap_certificate","material":{"kind":"provider"}},
            {"role":"eap_private_key","material":{"kind":"embedded"}},
            {"role":"inner_ca","material":{"kind":"file","reference":{"status":"unselected"}}},
            {"role":"inner_private_key","material":{"kind":"file","reference":{"status":"deferred"}}},
            {"role":"open_vpn_ca","material":{"kind":"file","reference":{"status":"selected","occurrence":1}}},
            {"role":"open_vpn_certificate","material":{"kind":"file","reference":{"status":"deferred"}}},
            {"role":"open_vpn_private_key","material":{"kind":"file","reference":{"status":"selected","occurrence":2}}},
            {"role":"open_vpn_static_key","material":{"kind":"file","reference":{"status":"deferred"}}}
        ]
    });
    assert_eq!(standalone["networkmanager_files"], files);
    assert!(cli(&[
        "scan",
        "--summary",
        "--record-move-evidence",
        "--save",
        db,
        keys,
        DOMAIN,
        "capture",
        "--",
        sources
    ])
    .status
    .success());
    let observation = cli(&[
        "observe-occurrence-networkmanager-lineage",
        db,
        keys,
        DOMAIN,
        "capture",
        AT,
        "--",
        "occ.00000",
        profile,
        "occ.00001",
        ca,
        "occ.00002",
        key,
        "occ.00003",
        unrelated,
    ]);
    assert!(
        observation.status.success() && observation.stderr.is_empty(),
        "{observation:?}"
    );
    let report: Value = serde_json::from_slice(&observation.stdout).unwrap();
    assert_eq!(report["schema_version"], 54);
    assert_eq!(report["recorded_sources"]["ordinals"], json!([0, 1, 2, 3]));
    assert_eq!(report["networkmanager_files"], files);
    let base = replay(&["from-format-lineage", "snapshot"], &observation.stdout);
    replay(&["put-format", db, keys, DOMAIN, "review"], &base);
    replay(
        &["put-format-lineage", db, keys, DOMAIN, "review"],
        &observation.stdout,
    );
    fs::rename(sources, fixture.0.join("moved")).unwrap();
    let reopened = cli(&["get-format-lineage", db, keys, DOMAIN, "review"]);
    assert!(
        reopened.status.success() && reopened.stderr.is_empty(),
        "{reopened:?}"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&reopened.stdout).unwrap(),
        report
    );
    for (sample, expected) in [("sample.01", 1), ("sample.02", 1), ("sample.03", 0)] {
        let impact = replay(&["from-format-lineage", "impact", sample], &reopened.stdout);
        let decoded: Value = serde_json::from_slice(&impact).unwrap();
        let workload_count = decoded["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["id"] == "workload.1")
            .count();
        assert_eq!(workload_count, expected);
    }
    let coverage = replay(
        &["from-format-lineage", "networkmanager-coverage"],
        &reopened.stdout,
    );
    for bytes in [
        &selection.stdout,
        &observation.stdout,
        &reopened.stdout,
        &coverage,
    ] {
        let text = std::str::from_utf8(bytes).unwrap();
        for marker in ["CANARY", "db4ec669", "remote.invalid", "U1lOVEhFVElD"] {
            assert!(!text.contains(marker));
        }
    }
    for (path, value) in [
        ("/format/rule_version", json!(77)),
        (
            "/networkmanager_files/declarations/0/material/reference/occurrence",
            json!(0),
        ),
        ("/networkmanager_files/declarations/1/role", json!("eap_ca")),
        (
            "/networkmanager_files/declarations/6/material",
            json!({"kind":"provider"}),
        ),
    ] {
        let mut tampered = report.clone();
        *tampered.pointer_mut(path).unwrap() = value;
        assert!(FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
    check_consumer_review(db, keys);
}

fn check_consumer_review(db: &str, keys: &str) {
    let before_profile_observed = "2099-02-28T00:00:00Z";
    let later = "2099-03-03T00:00:00Z";
    let ns = |at| {
        ds_domain::graph::timestamp(at)
            .unwrap()
            .timestamp_nanos_opt()
            .unwrap()
    };
    let declared: Vec<_> = [
        (0, 7, AT),
        (0, 12, later),
        (1, 11, AT),
        (2, 9, AT),
        (3, 99, AT),
    ]
    .into_iter()
    .map(|(occurrence, workload, observed)| {
        json!({
            "occurrence": occurrence, "workload": workload,
            "observed_ns": ns(observed), "valid_from_ns": ns(before_profile_observed),
        })
    })
    .collect();
    let attachment = replay(
        &["lineage-snapshot", db, keys, DOMAIN, "capture"],
        &serde_json::to_vec(&declared).unwrap(),
    );
    replay(
        &["put-lineage-with-receipt", db, keys, DOMAIN, "capture"],
        &attachment,
    );
    let review = |effective_at, known_at, through| {
        let request = json!({
            "schema_version": 1, "effective_at": effective_at, "known_at": known_at,
            "references_through": through,
        });
        replay(
            &[
                "review-networkmanager-workloads",
                db,
                keys,
                DOMAIN,
                "review",
                "--snapshot",
            ],
            &serde_json::to_vec(&request).unwrap(),
        )
    };
    let consumers = |review: &[u8], sample| {
        let impact = replay(
            &["from-networkmanager-workload-review", "impact", sample],
            review,
        );
        let report: Value = serde_json::from_slice(&impact).unwrap();
        let mut workloads = report["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| row["id"].as_str()?.strip_prefix("workload.consumer."))
            .map(|workload| workload.parse::<u16>().unwrap())
            .collect::<Vec<_>>();
        workloads.sort_unstable();
        workloads
    };
    let at = review(later, AT, 1);
    let report_bytes = replay(&["from-networkmanager-workload-review", "report"], &at);
    let report: Value = serde_json::from_slice(&report_bytes).unwrap();
    let report = &report["result"];
    assert_eq!(report["reference_coverage"]["receipt"], 1);
    assert_eq!(report["runtime_use_unverified"], true);
    assert_eq!(report["declaration_links_effective"], true);
    assert_eq!(report["files"].as_array().unwrap().len(), 3);
    assert_eq!(report["files"][0]["declared_after_known_at"], 1);
    assert_eq!(
        report["files"][1]["settings"],
        json!([{"declaration":1,"role":"eap_ca"},{"declaration":6,"role":"open_vpn_ca"}])
    );
    assert_eq!(consumers(&at, "sample.01"), [7, 11]);
    assert_eq!(consumers(&at, "sample.02"), [7, 9]);
    assert!(consumers(&at, "sample.03").is_empty());
    assert_eq!(consumers(&review(later, later, 1), "sample.02"), [7, 9, 12]);
    assert_eq!(
        consumers(&review(before_profile_observed, AT, 1), "sample.02"),
        [9]
    );
    assert!(consumers(&review(later, AT, 0), "sample.02").is_empty());
    for bytes in [&at, &report_bytes] {
        let text = std::str::from_utf8(bytes).unwrap();
        for marker in ["CANARY", "db4ec669", "remote.invalid", "U1lOVEhFVElD"] {
            assert!(!text.contains(marker));
        }
    }
    let snapshot: Value = serde_json::from_slice(&at).unwrap();
    assert_eq!(snapshot["schema_version"], 19);
    for (field, invalid) in [
        ("schema_version", json!(17)),
        ("references_through", json!(0)),
        ("known_ns", json!(ns(before_profile_observed))),
    ] {
        let mut tampered = snapshot.clone();
        tampered[field] = invalid;
        assert!(Review::decode(&serde_json::to_vec(&tampered).unwrap()).is_none());
    }
}

#[test]
fn networkmanager_requires_an_unambiguous_profile_and_scopes_plugin_keys() {
    let fixture = Fixture::new();
    let profile = fixture.0.join("test.nmconnection");
    let profile = profile.to_str().unwrap();
    for (text, is_profile) in [
        ("[connection]\nid=sample\ntype=wifi\n".to_owned(), false),
        (format!("{CONNECTION}type=wifi\ntype=vpn\n"), false),
        (format!("{CONNECTION}type=wifi\n[wifi-security]\npsk=SYNTHETIC\n[802-11-wireless-security]\npsk=SYNTHETIC\n"), false),
        (format!("{CONNECTION}type=wifi\n[802-11-wireless-security]\npsk=SYNTHETIC\n"), true),
        (format!("{CONNECTION}type=vpn\n[vpn]\nservice-type=org.freedesktop.NetworkManager.other\nca=/somewhere-CANARY.pem\n"), true),
    ] {
        fs::write(profile, text).unwrap();
        let output = cli(&["synthetic-networkmanager-lineage", AT, profile, "--"]);
        assert_eq!(output.status.success(), is_profile, "{output:?}");
        if is_profile {
            let result: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(result["networkmanager_files"]["declarations"], json!([]));
            let output = std::str::from_utf8(&output.stdout).unwrap();
            assert!(!output.contains("CANARY") && !output.contains("SYNTHETIC"));
        }
    }
}
