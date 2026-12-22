use super::{cli, pipe, replay, Fixture, CONNECTION, DOMAIN};
use ds_domain::formats::lineage::networkmanager_comparison::PAGE_SIZE;
use serde_json::{json, Value};
use std::{fs, os::unix::fs::DirBuilderExt, path::Path};

#[test]
fn networkmanager_comparison_requires_alignment_and_preserves_recorded_roles() {
    let fixture = Fixture::new();
    let db = fixture.0.join("catalog");
    let keys_path = fixture.keys();
    let [db_path, keys] = [&db, &keys_path].map(|path| path.to_str().unwrap());
    let earlier = fixture.0.join("earlier");
    let later = fixture.0.join("later");
    for path in [&db, &earlier, &later] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let create = |source: &Path| {
        let files = [
            "00-profile-CANARY",
            "01-ca-CANARY",
            "02-key-CANARY",
            "03-vpn-key-CANARY",
            "04-new-key-CANARY",
        ]
        .map(|name| source.join(name));
        for path in &files[1..] {
            fs::write(path, "SYNTHETIC-CANARY").unwrap();
        }
        files
    };
    let before = create(&earlier);
    let after = create(&later);
    let [before_profile, before_ca, before_key, before_vpn, _] =
        before.each_ref().map(|path| path.to_str().unwrap());
    let [after_profile, after_ca, after_key, after_vpn, after_new_key] =
        after.each_ref().map(|path| path.to_str().unwrap());
    let vpn = "[vpn]\nservice-type=org.freedesktop.NetworkManager.openvpn";
    fs::write(before_profile, format!(
        "{CONNECTION}type=vpn\n[802-1x]\nca-cert={before_ca}\nprivate-key={before_key}\n\
         client-cert=pkcs11:object=TOKEN-CANARY\nphase2-ca-cert=\nphase2-client-cert=relative-CANARY\n\
         {vpn}\nkey={before_vpn}\n"
    )).unwrap();
    fs::write(
        after_profile,
        format!(
            "{CONNECTION}type=vpn\n[802-1x]\nca-cert={after_ca}\nprivate-key={after_new_key}\n\
         client-cert=data:;base64,U1lOVEhFVElD\nphase2-client-cert=relative-CANARY\n\
         phase2-private-key=relative-CANARY\nsystem-ca-certs=true\n{vpn}\nkey={after_vpn}\n"
        ),
    )
    .unwrap();
    let record = |run, at, source: &Path, selection: &[&str]| {
        let output = cli(&[
            "scan",
            "--summary",
            "--record-move-evidence",
            "--save",
            db_path,
            keys,
            DOMAIN,
            run,
            "--",
            source.to_str().unwrap(),
        ]);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let output = cli(&[
            &[
                "observe-occurrence-networkmanager-lineage",
                db_path,
                keys,
                DOMAIN,
                run,
                at,
                "--",
            ][..],
            selection,
        ]
        .concat());
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        let base = replay(&["from-format-lineage", "snapshot"], &output.stdout);
        replay(&["put-format", db_path, keys, DOMAIN, run], &base);
        replay(
            &["put-format-lineage", db_path, keys, DOMAIN, run],
            &output.stdout,
        );
    };
    let early = "2099-03-01T00:00:00Z";
    let late = "2099-03-02T00:00:00Z";
    record(
        "earlier",
        early,
        &earlier,
        &[
            "occ.00000",
            before_profile,
            "occ.00001",
            before_ca,
            "occ.00002",
            before_key,
            "occ.00003",
            before_vpn,
        ],
    );
    record(
        "later",
        late,
        &later,
        &[
            "occ.00000",
            after_profile,
            "occ.00004",
            after_new_key,
            "occ.00001",
            after_ca,
            "occ.00002",
            after_key,
            "occ.00003",
            after_vpn,
        ],
    );
    fs::rename(earlier, fixture.0.join("earlier-moved")).unwrap();
    fs::rename(later, fixture.0.join("later-moved")).unwrap();
    let load = |run| {
        let output = cli(&["get-format-lineage", db_path, keys, DOMAIN, run]);
        assert!(
            output.status.success() && output.stderr.is_empty(),
            "{output:?}"
        );
        output.stdout
    };
    let before = load("earlier");
    let after = load("later");
    let frames = |left: &[u8], right: &[u8], targets: Value| {
        [
            left,
            right,
            &serde_json::to_vec(&json!({"targets": targets})).unwrap(),
        ]
        .concat()
    };
    let pairs = json!([{"earlier":2,"later":3},{"earlier":1,"later":2}]);
    let input = frames(&before, &after, pairs.clone());
    let bytes = replay(&["compare-networkmanager-lineages", "snapshot"], &input);
    let report_bytes = replay(
        &["from-networkmanager-lineage-comparison", "changes"],
        &bytes,
    );
    assert_eq!(
        report_bytes,
        replay(&["compare-networkmanager-lineages", "changes"], &input)
    );
    let report: Value = serde_json::from_slice(&report_bytes).unwrap();
    let report = &report["result"];
    assert_eq!(report["earlier"]["capture"]["sequence"], 1);
    assert_eq!(report["later"]["capture"]["sequence"], 2);
    assert_eq!(report["later"]["profile_ordinal"], 0);
    assert_eq!(report["later"]["system_ca_certificates"], true);
    assert_eq!(report["target_evidence"].as_array().unwrap().len(), 2);
    let role = |name| {
        report["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["role"] == name)
            .unwrap()
    };
    assert_eq!(role("eap_ca")["status"], "aligned_target");
    assert_eq!(role("eap_ca")["later"]["ordinal"], 1);
    assert_eq!(
        role("eap_ca")["later"]["material"]["reference"]["occurrence"],
        2
    );
    assert_eq!(role("eap_certificate")["status"], "recorded_state_changed");
    assert_eq!(
        role("eap_private_key")["status"],
        "different_aligned_target"
    );
    assert_eq!(role("inner_ca")["status"], "earlier_only");
    assert_eq!(role("inner_certificate")["status"], "same_recorded_state");
    assert_eq!(role("inner_private_key")["status"], "later_only");
    assert_eq!(role("open_vpn_private_key")["status"], "unpaired_targets");
    let decoded: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded["schema_version"], 2);
    assert_eq!(
        decoded["alignment"]["targets"],
        json!([{"earlier":1,"later":2},{"earlier":2,"later":3}])
    );
    for (side, expected) in [("earlier", before.as_slice()), ("later", after.as_slice())] {
        let restored = replay(&["from-networkmanager-lineage-comparison", side], &bytes);
        assert_eq!(
            serde_json::from_slice::<Value>(&restored).unwrap(),
            serde_json::from_slice::<Value>(expected).unwrap(),
        );
    }
    for wrong in [
        json!([{"earlier":0,"later":1}]),
        json!([{"earlier":1,"later":2},{"earlier":1,"later":3}]),
        json!([{"earlier":1,"later":2},{"earlier":2,"later":2}]),
        json!([{"earlier":3,"later":5}]),
    ] {
        assert!(
            ds_domain::formats::lineage::networkmanager_comparison::Comparison::from_records(
                &frames(&before, &after, wrong),
            )
            .is_none()
        );
    }
    assert!(
        ds_domain::formats::lineage::networkmanager_comparison::Comparison::from_records(&frames(
            &after, &before, pairs
        ),)
        .is_none()
    );
    for output in [&bytes, &report_bytes] {
        let rendered = std::str::from_utf8(output).unwrap();
        for marker in ["CANARY", "db4ec669", "U1lOVEhFVElD"] {
            assert!(!rendered.contains(marker));
        }
    }
    let changed = replay(
        &["compare-networkmanager-lineages", "snapshot"],
        &frames(&before, &after, json!([])),
    );
    archive_comparison(db_path, keys, &bytes, &changed, &report_bytes);
}

fn archive_comparison(db: &str, keys: &str, original: &[u8], changed: &[u8], changes: &[u8]) {
    let put = "put-networkmanager-lineage-comparison";
    let get = "get-networkmanager-lineage-comparison";
    let list = "list-networkmanager-lineage-comparisons";
    let first = "report-00";
    for index in 0..=PAGE_SIZE {
        let run = format!("report-{index:02}");
        let result = replay(&[put, db, keys, DOMAIN, &run], original);
        assert_eq!(
            serde_json::from_slice::<Value>(&result).unwrap(),
            json!({"stored":true})
        );
    }
    let formatted =
        serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(original).unwrap()).unwrap();
    replay(&[put, db, keys, DOMAIN, first], &formatted);
    for payload in [changed, b"{}"] {
        let result = pipe(&[put, db, keys, DOMAIN, first], payload);
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
    }
    let reopened = cli(&[get, db, keys, DOMAIN, first]);
    assert!(
        reopened.status.success() && reopened.stderr.is_empty(),
        "{reopened:?}"
    );
    assert_eq!(reopened.stdout, original);
    assert_eq!(
        replay(
            &["from-networkmanager-lineage-comparison", "changes"],
            &reopened.stdout
        ),
        changes
    );
    let page = cli(&[list, db, keys, DOMAIN]);
    assert!(page.status.success() && page.stderr.is_empty(), "{page:?}");
    let page: Value = serde_json::from_slice(&page.stdout).unwrap();
    assert_eq!(page["runs"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(
        page["runs"][0],
        json!({
            "run": first, "earlier_at":"2099-03-01T00:00:00Z", "later_at":"2099-03-02T00:00:00Z",
            "earlier_references":3, "later_references":3, "paired_targets":2
        })
    );
    let after = page["next_after"].as_str().unwrap();
    let final_page = cli(&[list, db, keys, DOMAIN, after]);
    assert!(
        final_page.status.success() && final_page.stderr.is_empty(),
        "{final_page:?}"
    );
    let final_page: Value = serde_json::from_slice(&final_page.stdout).unwrap();
    assert_eq!(final_page["runs"].as_array().unwrap().len(), 1);
    assert_eq!(
        final_page["runs"][0]["run"],
        format!("report-{PAGE_SIZE:02}")
    );
    assert_eq!(final_page["next_after"], Value::Null);
    assert!(cli(&["verify", db, keys, DOMAIN]).status.success());
}
