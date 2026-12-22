use super::{cli, Fixture};
use ds_domain::{
    formats::{
        lineage::{transfer::Source, FormatLineage},
        occurrence_review::capture_impact::Snapshot,
        FormatEvidence, FormatSnapshot, RULE_VERSION,
    },
    graph::timestamp,
    ssh::{
        configuration::Kind,
        known_hosts::{comparison::Comparison, Review},
        workloads::transfer::PairSource,
        SshSnapshot,
    },
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::unix::fs::DirBuilderExt,
    process::{Command, Output, Stdio},
};

fn accepted(output: Output) -> Vec<u8> {
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("CANARY") && !text.contains("path_hex"));
    output.stdout
}

fn pipe(args: &[&str], input: &[u8]) -> Vec<u8> {
    accepted(pipe_output(args, input))
}

fn pipe_output(args: &[&str], input: &[u8]) -> Output {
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
fn archives_distinct_ssh_certificates_and_replays_their_recorded_positions() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("source");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let first = root_path.join("a-CANARY");
    let second = root_path.join("b-CANARY");
    let bundle = include_str!("../../../../fixtures/ssh-certificates-v1.txt");
    let mut records = bundle.lines().skip(1);
    let user = records.next().unwrap();
    let host = records.next().unwrap();
    fs::write(
        &first,
        format!(
            "{user}\n{}\n",
            user.replace("comment-CANARY-1", "duplicate-CANARY")
        ),
    )
    .unwrap();
    fs::write(&second, format!("# header-CANARY\n\n{host}\n")).unwrap();
    let [db, keys, root, user_file, host_file] =
        [&db_path, &keys_path, &root_path, &first, &second].map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let at = "2099-06-02T00:00:00Z";
    let detached = pipe(
        &["synthetic-ssh", at, "certificates", "snapshot"],
        bundle.as_bytes(),
    );
    let value: Value = serde_json::from_slice(&detached).unwrap();
    assert_eq!(value["schema_version"], 7);
    assert_eq!(value["certificates"]["entries"], json!([0, 1]));

    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &domain,
        &["capture", "--", root],
    ]
    .concat()));
    let observe = |mode| {
        cli(&[
            &["observe-occurrence-ssh"][..],
            &domain,
            &[
                "capture",
                at,
                "certificates",
                mode,
                "--",
                "occ.00001",
                host_file,
                "occ.00000",
                user_file,
            ],
        ]
        .concat())
    };
    let snapshot = accepted(observe("snapshot"));
    let wire: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(wire["schema_version"], 8);
    assert_eq!(wire["certificates"]["entries"], json!([0, 1, 1]));
    let archived = [&domain[..], &["certs"]].concat();
    pipe(&[&["put-ssh"][..], &archived].concat(), &snapshot);
    let replay = accepted(cli(&[&["get-ssh"][..], &archived].concat()));
    assert_eq!(SshSnapshot::decode(&snapshot), SshSnapshot::decode(&replay));

    let inventory = pipe(&["from-ssh-snapshot", "inventory"], &replay);
    assert_eq!(inventory, accepted(observe("inventory")));
    let result: Value = serde_json::from_slice(&inventory).unwrap();
    assert_eq!(result["result"]["distinct_certificates"], 2);
    assert_eq!(result["result"]["distinct_public_keys"], 0);
    let entries = result["result"]["entries"].as_array().unwrap();
    assert_eq!(
        entries[0]["certificate"],
        json!({"kind":"host", "valid_after":1_704_067_200, "valid_before":1_735_689_600})
    );
    assert_eq!(
        entries[0]["recorded_position"],
        json!({"ordinal":1, "line":3})
    );
    assert_eq!(entries[1]["certificate"]["kind"], "user");
    assert_eq!(entries[1]["asset"], "certificate.01");
    assert_eq!(entries[2]["asset"], "certificate.01");
    assert_eq!(
        entries[2]["recorded_position"],
        json!({"ordinal":0, "line":2})
    );
    let graph = SshSnapshot::decode(&snapshot).unwrap().graph().unwrap();
    assert!(graph.node("certificate.00").is_some());
    assert!(graph.graph().relationships.is_empty());
    let source = accepted(cli(&[
        &["export-ssh-source"][..],
        &domain,
        &["certs", "71"],
    ]
    .concat()));
    let source = ds_domain::ssh::workloads::transfer::Source::decode(&source).unwrap();
    assert_eq!(
        Some(source.inventory()),
        SshSnapshot::decode(&replay).as_ref()
    );
    fs::write(user_file, "synthetic replacement").unwrap();
    let rejected = observe("snapshot");
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    assert_eq!(
        pipe(&["from-ssh-snapshot", "inventory"], &replay),
        inventory
    );
}

#[test]
fn traces_only_recorded_certificate_file_declarations_from_the_same_capture() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root_path = fixture.0.join("source");
    for path in [&db_path, &root_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [config, user, unobserved, host] =
        ["a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY"].map(|file| root_path.join(file));
    fs::write(&config, b"Host app-CANARY\nCertificateFile b-CANARY\nCertificateFile c-CANARY\nCertificateFile absent-CANARY\nCertificateFile ~/.ssh/CANARY\nCertificateFile none\nMatch host other-CANARY\nUserKnownHostsFile b-CANARY\nIdentityFile b-CANARY\n").unwrap();
    let mut certificates = include_str!("../../../../fixtures/ssh-certificates-v1.txt")
        .lines()
        .skip(1);
    fs::write(
        &user,
        format!("# synthetic\n{}\n", certificates.next().unwrap()),
    )
    .unwrap();
    fs::write(&unobserved, b"synthetic file without inventory").unwrap();
    fs::write(&host, certificates.next().unwrap()).unwrap();

    let [db, keys, root, config, user, unobserved, host] = [
        &db_path,
        &keys_path,
        &root_path,
        &config,
        &user,
        &unobserved,
        &host,
    ]
    .map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let config_at = "2099-06-02T00:00:00Z";
    let certs_at = "2099-06-03T00:00:00Z";
    for (capture, inventory) in [("capture", "certs"), ("other", "other-certs")] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &domain,
            &[capture, "--", root],
        ]
        .concat()));
        let snapshot = accepted(cli(&[
            &["observe-occurrence-ssh"][..],
            &domain,
            &[
                capture,
                certs_at,
                "certificates",
                "snapshot",
                "--",
                "occ.00001",
                user,
                "occ.00003",
                host,
            ],
        ]
        .concat()));
        pipe(
            &[&["put-ssh"][..], &domain, &[inventory]].concat(),
            &snapshot,
        );
    }
    let config_snapshot = accepted(cli(&[
        &["observe-occurrence-ssh-config-lineage"][..],
        &domain,
        &[
            "capture",
            config_at,
            "--base",
            root,
            "--",
            "occ.00000",
            config,
            "occ.00002",
            unobserved,
            "occ.00001",
            user,
        ],
    ]
    .concat()));
    let format = pipe(&["from-format-lineage", "snapshot"], &config_snapshot);
    pipe(
        &[&["put-format"][..], &domain, &["configuration"]].concat(),
        &format,
    );
    pipe(
        &[&["put-format-lineage"][..], &domain, &["configuration"]].concat(),
        &config_snapshot,
    );

    let review = |command, inventory, mode| {
        cli(&[&[command][..], &domain, &["configuration", inventory, mode]].concat())
    };
    let command = "review-ssh-config-certificates";
    let reopen = "from-ssh-config-certificates";
    let snapshot = accepted(review(command, "certs", "snapshot"));
    let decoded = Review::decode_for(Kind::Certificates, &snapshot).unwrap();
    assert_eq!(decoded.encode().unwrap(), snapshot[..snapshot.len() - 1]);
    assert!(Review::decode(&snapshot).is_none());
    let mut tampered: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(tampered["schema_version"], 2);
    tampered["schema_version"] = json!(1);
    for rejected in [
        review(command, "other-certs", "snapshot"),
        review("review-ssh-config-known-hosts", "certs", "snapshot"),
        pipe_output(&[reopen, "report"], &serde_json::to_vec(&tampered).unwrap()),
    ] {
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }

    let report = accepted(review(command, "certs", "report"));
    assert_eq!(pipe(&[reopen, "report"], &snapshot), report);
    let report: Value = serde_json::from_slice(&report).unwrap();
    let result = &report["result"];
    assert_eq!(result["certificates_observed_at"], certs_at);
    assert!(result.get("known_hosts_observed_at").is_none());
    assert_eq!(
        result["blocks"][1]["declarations"],
        json!([
            {"role":"certificate","file":{"status":"inventoried","ordinal":1}},
            {"role":"certificate","file":{"status":"selected","ordinal":2}},
            {"role":"certificate","file":{"status":"unselected"}},
            {"role":"certificate","file":{"status":"deferred"}},
            {"role":"certificate","file":{"status":"disabled"}}
        ])
    );
    assert_eq!(result["blocks"][2]["declarations"], json!([]));
    assert_eq!(result["entries"][0]["asset"], "certificate.00");
    assert_eq!(result["entries"][0]["certificate"]["kind"], "user");
    assert_eq!(
        result["entries"][0]["recorded_position"],
        json!({"ordinal":1,"line":2})
    );
    assert_eq!(result["entries"][1]["certificate"]["kind"], "host");
    let impacted = |certificate, at| {
        let reply: Value = serde_json::from_slice(&pipe(
            &[reopen, "impact", certificate, "--as-of", at],
            &snapshot,
        ))
        .unwrap();
        reply["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| {
                let id = item["id"].as_str().unwrap();
                if !id.starts_with("workload.") {
                    return None;
                }
                assert_eq!(item["confirmed_path_found"], false);
                Some(id.to_owned())
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(impacted("certificate.00", certs_at), ["workload.2"]);
    assert!(impacted("certificate.00", config_at).is_empty());
    assert!(impacted("certificate.01", certs_at).is_empty());
    fs::write(user, b"synthetic replacement").unwrap();
    assert_eq!(accepted(review(command, "certs", "snapshot")), snapshot);
}

#[test]
fn links_authorized_key_entries_to_selected_server_declarations() {
    use ds_domain::ssh::configuration::Review;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&db_path, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [config, keys_file, extra, other] =
        ["a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY"].map(|file| source.join(file));
    fs::write(&config, format!(
        "Include conf-CANARY/*.conf\nPermitRootLogin no\nAuthorizedKeysFile b-CANARY \"{}\" absent-CANARY\nMatch User account-CANARY\nAuthorizedKeysFile %h/CANARY */CANARY\nMatch Group group-CANARY\nAuthorizedKeysFile none\n",
        extra.display(),
    )).unwrap();
    let key = include_str!("../../../../fixtures/ssh-public-v1.txt")
        .lines()
        .find(|line| line.starts_with("ssh-"))
        .unwrap();
    fs::write(&keys_file, format!("# synthetic\nrestrict {key}\n")).unwrap();
    fs::write(&other, key).unwrap();
    fs::write(&extra, "# no supplied inventory").unwrap();
    let [db, keys, source, config, keys_file, extra, other] = [
        &db_path, &keys_path, &source, &config, &keys_file, &extra, &other,
    ]
    .map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let configuration_at = "2099-06-02T00:00:00Z";
    let inventory_at = "2099-06-03T00:00:00Z";

    for (scan, inventory) in [("capture", "keys"), ("later", "later-keys")] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[scan, "--", source],
        ]
        .concat()));
        let report = accepted(cli(&[
            &["observe-occurrence-ssh"][..],
            &scope,
            &[
                scan,
                inventory_at,
                "authorized-keys",
                "snapshot",
                "--",
                "occ.00001",
                keys_file,
                "occ.00003",
                other,
            ],
        ]
        .concat()));
        pipe(&[&["put-ssh"][..], &scope, &[inventory]].concat(), &report);
    }
    let lineage = accepted(cli(&[
        &["observe-occurrence-ssh-config-lineage"][..],
        &scope,
        &[
            "capture",
            configuration_at,
            "--base",
            source,
            "--",
            "occ.00000",
            config,
            "occ.00002",
            extra,
            "occ.00001",
            keys_file,
        ],
    ]
    .concat()));
    let mut typed: Value = serde_json::from_slice(&lineage).unwrap();
    assert_eq!(typed["schema_version"], 58);
    typed["schema_version"] = json!(20);
    assert!(FormatLineage::decode(&serde_json::to_vec(&typed).unwrap()).is_none());
    let format = pipe(&["from-format-lineage", "snapshot"], &lineage);
    let typed_format: Value = serde_json::from_slice(&format).unwrap();
    assert_eq!(
        typed_format["samples"][0],
        json!(["ssh_server_config", true])
    );
    assert!(FormatEvidence::from_rule_id("format.v80.ssh-server-config").is_none());
    assert!(FormatEvidence::from_rule_id("format.v81.ssh-server-config").is_some());
    pipe(
        &[&["put-format"][..], &scope, &["configuration"]].concat(),
        &format,
    );
    pipe(
        &[&["put-format-lineage"][..], &scope, &["configuration"]].concat(),
        &lineage,
    );

    let review = |command, inventory, mode| {
        cli(&[&[command][..], &scope, &["configuration", inventory, mode]].concat())
    };
    let command = "review-ssh-config-authorized-keys";
    let reopen = "from-ssh-config-authorized-keys";
    let snapshot = accepted(review(command, "keys", "snapshot"));
    let checked = Review::decode_for(Kind::AuthorizedKeys, &snapshot).unwrap();
    assert_eq!(checked.encode().unwrap(), snapshot[..snapshot.len() - 1]);
    for rejected in [
        review(command, "later-keys", "snapshot"),
        review("review-ssh-config-known-hosts", "keys", "snapshot"),
        pipe_output(&["from-ssh-config-certificates", "report"], &snapshot),
    ] {
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
    let report = accepted(review(command, "keys", "report"));
    assert_eq!(pipe(&[reopen, "report"], &snapshot), report);
    let result: Value = serde_json::from_slice::<Value>(&report).unwrap()["result"].clone();
    assert_eq!(result["authorized_keys_observed_at"], inventory_at);
    assert_eq!(result["blocks"][0]["deferred_includes"], 1);
    assert_eq!(
        result["blocks"][0]["declarations"],
        json!([
            {"role":"authorized_keys","file":{"status":"inventoried","ordinal":1}},
            {"role":"authorized_keys","file":{"status":"selected","ordinal":2}},
            {"role":"authorized_keys","file":{"status":"unselected"}}
        ])
    );
    assert_eq!(
        result["blocks"][1]["declarations"],
        json!([
            {"role":"authorized_keys","file":{"status":"deferred"}},
            {"role":"authorized_keys","file":{"status":"deferred"}}
        ])
    );
    assert_eq!(
        result["blocks"][2]["declarations"],
        json!([
            {"role":"authorized_keys","file":{"status":"disabled"}}
        ])
    );
    assert_eq!(
        result["entries"][0]["recorded_position"],
        json!({"ordinal":1,"line":2})
    );
    assert_eq!(result["entries"][0]["options_present"], true);
    assert_eq!(result["entries"][0]["asset"], result["entries"][1]["asset"]);
    let impact = |subject, at| {
        let report = pipe(&[reopen, "impact", subject, "--as-of", at], &snapshot);
        serde_json::from_slice::<Value>(&report).unwrap()["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str().unwrap();
                if id.starts_with("workload.") {
                    assert_eq!(row["confirmed_path_found"], false);
                    return Some(id.to_owned());
                }
                None
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(impact("entry.00", inventory_at), ["workload.1"]);
    assert!(impact("entry.00", configuration_at).is_empty());
    assert!(impact("entry.01", inventory_at).is_empty());
    fs::rename(source, fixture.0.join("relocated")).unwrap();
    assert_eq!(accepted(review(command, "keys", "snapshot")), snapshot);
}

#[test]
fn traces_server_ca_and_revoked_public_keys_in_separate_roles() {
    use ds_domain::ssh::configuration::Review;

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db_path, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [config, ca, revoked, binary, authorized] =
        ["a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY", "e-CANARY"].map(|file| root.join(file));
    fs::write(&config, format!(
        "TrustedUserCAKeys \"{}\"\nAuthorizedKeysFile e-CANARY\nMatch User text-CANARY\nRevokedKeys {}\nMatch User binary-CANARY\nRevokedKeys {}\nTrustedUserCAKeys e-CANARY\nMatch User disabled-CANARY\nTrustedUserCAKeys none\nRevokedKeys none\n",
        ca.display(), revoked.display(), binary.display(),
    )).unwrap();
    let key = include_str!("../../../../fixtures/ssh-public-v1.txt")
        .lines()
        .find(|line| line.starts_with("ssh-"))
        .unwrap();
    fs::write(&ca, format!("{key}\n")).unwrap();
    fs::write(&revoked, format!("# synthetic\n{key}\n")).unwrap();
    fs::write(&authorized, format!("{key}\n")).unwrap();
    let header = [b"SSHKRL\n\0\0\0\0\x01".as_slice(), &[0u8; 32]].concat();
    fs::write(&binary, &header).unwrap();
    let [db, keys, root, config, ca, revoked, binary, authorized] = [
        &db_path,
        &keys_path,
        &root,
        &config,
        &ca,
        &revoked,
        &binary,
        &authorized,
    ]
    .map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let config_at = "2099-06-02T00:00:00Z";
    let keys_at = "2099-06-03T00:00:00Z";

    for (scan, inventory, kind) in [
        ("capture", "keys", "public"),
        ("other", "other-keys", "public"),
    ] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[scan, "--", root],
        ]
        .concat()));
        let report = accepted(cli(&[
            &["observe-occurrence-ssh"][..],
            &scope,
            &[
                scan,
                keys_at,
                kind,
                "snapshot",
                "--",
                "occ.00001",
                ca,
                "occ.00002",
                revoked,
            ],
        ]
        .concat()));
        pipe(&[&["put-ssh"][..], &scope, &[inventory]].concat(), &report);
    }
    let lineage = accepted(cli(&[
        &["observe-occurrence-ssh-config-lineage"][..],
        &scope,
        &[
            "capture",
            config_at,
            "--base",
            root,
            "--",
            "occ.00000",
            config,
            "occ.00001",
            ca,
            "occ.00002",
            revoked,
            "occ.00003",
            binary,
            "occ.00004",
            authorized,
        ],
    ]
    .concat()));
    let mut typed: Value = serde_json::from_slice(&lineage).unwrap();
    assert_eq!(typed["schema_version"], 60);
    assert_eq!(
        typed["format"]["rule_version"],
        ds_domain::formats::RULE_VERSION
    );
    assert_eq!(
        typed["format"]["samples"][3],
        json!(["ssh_krl_header", false])
    );
    for (pointer, value) in [
        ("/schema_version", json!(58)),
        ("/format/rule_version", json!(81)),
    ] {
        let mut invalid = typed.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    assert!(FormatEvidence::from_rule_id("format.v81.ssh-krl-header").is_none());
    assert!(FormatEvidence::from_rule_id("format.v82.ssh-krl-header").is_some());
    let format = pipe(&["from-format-lineage", "snapshot"], &lineage);
    pipe(
        &[&["put-format"][..], &scope, &["configuration"]].concat(),
        &format,
    );
    pipe(
        &[&["put-format-lineage"][..], &scope, &["configuration"]].concat(),
        &lineage,
    );

    let command = "review-ssh-config-server-key-policy";
    let reopen = "from-ssh-config-server-key-policy";
    let review = |cmd, inventory, mode| {
        cli(&[&[cmd][..], &scope, &["configuration", inventory, mode]].concat())
    };
    let snapshot = accepted(review(command, "keys", "snapshot"));
    let verified = Review::decode_for(Kind::ServerKeyPolicy, &snapshot).unwrap();
    assert_eq!(verified.encode().unwrap(), snapshot[..snapshot.len() - 1]);
    typed = serde_json::from_slice(&snapshot).unwrap();
    typed["inventory"]["recorded_sources"]["files"][1]["ordinal"] = json!(3);
    for rejected in [
        review(command, "other-keys", "snapshot"),
        review("review-ssh-config-authorized-keys", "keys", "snapshot"),
        pipe_output(&[reopen, "report"], &serde_json::to_vec(&typed).unwrap()),
    ] {
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
    let report = accepted(review(command, "keys", "report"));
    assert_eq!(pipe(&[reopen, "report"], &snapshot), report);
    let result: Value = serde_json::from_slice::<Value>(&report).unwrap()["result"].clone();
    assert_eq!(result["server_key_policy_observed_at"], keys_at);
    assert_eq!(
        result["blocks"][0]["declarations"],
        json!([
            {"role":"trusted_user_ca_keys","file":{"status":"inventoried","ordinal":1},"observed_format":"ssh-public-keys"}
        ])
    );
    assert_eq!(
        result["blocks"][1]["declarations"],
        json!([
            {"role":"revoked_keys","file":{"status":"inventoried","ordinal":2},"observed_format":"ssh-public-keys"}
        ])
    );
    assert_eq!(
        result["blocks"][2]["declarations"],
        json!([
            {"role":"revoked_keys","file":{"status":"selected","ordinal":3},"observed_format":"ssh-krl-header"},
            {"role":"trusted_user_ca_keys","file":{"status":"deferred"}}
        ])
    );
    assert!(result["blocks"][3]["declarations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|entry| entry["file"]["status"] == "disabled"));
    assert_eq!(result["entries"][0]["asset"], result["entries"][1]["asset"]);
    assert_eq!(
        result["entries"][1]["recorded_position"],
        json!({"ordinal":2,"line":2})
    );
    for (entry, block) in [("entry.00", "workload.1"), ("entry.01", "workload.2")] {
        let output = pipe(&[reopen, "impact", entry], &snapshot);
        let impact: Value = serde_json::from_slice(&output).unwrap();
        let reached = impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str().unwrap();
                if id.starts_with("workload.") {
                    assert_eq!(row["confirmed_path_found"], false);
                    return Some(id);
                }
                None
            })
            .collect::<Vec<_>>();
        assert_eq!(reached, [block]);
    }
    fs::rename(root, fixture.0.join("relocated")).unwrap();
    assert_eq!(accepted(review(command, "keys", "snapshot")), snapshot);
}

#[test]
fn binds_only_approved_large_revocation_list_headers_to_server_declarations() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&db_path, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [config, ca, krl, unrelated, wrong, conflict, over_limit, over_config] = [
        "a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY", "e-CANARY", "f-CANARY", "g-CANARY",
        "h-CANARY",
    ]
    .map(|name| root.join(name));
    fs::write(&config, format!(
        "TrustedUserCAKeys {}\nRevokedKeys {}\nMatch User wrong-CANARY\nRevokedKeys {}\nMatch User limit-CANARY\nRevokedKeys {}\n",
        ca.display(), krl.display(), wrong.display(), over_limit.display(),
    )).unwrap();
    fs::write(
        &conflict,
        format!(
            "TrustedUserCAKeys {}\nRevokedKeys {}\n",
            krl.display(),
            krl.display()
        ),
    )
    .unwrap();
    let key = include_str!("../../../../fixtures/ssh-public-v1.txt")
        .lines()
        .find(|line| line.starts_with("ssh-"))
        .unwrap();
    fs::write(&ca, format!("{key}\n")).unwrap();
    let mut list = [b"SSHKRL\n\0\0\0\0\x01".as_slice(), &[0u8; 32]].concat();
    list.extend_from_slice(&[0xff, 0, 0, 0x24, 0]);
    list.resize(list.len() + 0x2400, 0);
    fs::write(&krl, &list).unwrap();
    fs::write(&unrelated, &list).unwrap();
    let mut other_header = vec![0x1f, 0x8b, 0x08];
    other_header.resize(list.len(), 0);
    fs::write(&wrong, &other_header).unwrap();
    fs::write(&over_limit, &list).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&over_limit)
        .unwrap()
        .set_len(ds_domain::formats::MAX_SSH_KRL_LINEAGE_BYTES as u64 + 1)
        .unwrap();
    fs::write(
        &over_config,
        format!(
            "RevokedKeys {}\n{}",
            krl.display(),
            "# synthetic\n".repeat(900)
        ),
    )
    .unwrap();

    let [db, keys, root, config, ca, krl, unrelated, wrong, conflict, over_limit, over_config] = [
        &db_path,
        &keys_path,
        &root,
        &config,
        &ca,
        &krl,
        &unrelated,
        &wrong,
        &conflict,
        &over_limit,
        &over_config,
    ]
    .map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let config_at = "2099-06-02T00:00:00Z";
    let keys_at = "2099-06-03T00:00:00Z";
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scope,
        &["capture", "--", root],
    ]
    .concat()));
    let observe = |flags: &[&str], selected: &[&str]| {
        cli(&[
            &["observe-occurrence-ssh-config-lineage"][..],
            &scope,
            &["capture", config_at],
            flags,
            &["--"],
            selected,
        ]
        .concat())
    };
    let selected = ["occ.00000", config, "occ.00001", ca, "occ.00002", krl];
    for rejected in [
        observe(&[], &selected),
        observe(
            &["--with-headers"],
            &["occ.00000", config, "occ.00003", unrelated],
        ),
        observe(
            &["--with-headers"],
            &["occ.00000", config, "occ.00004", wrong],
        ),
        observe(
            &["--with-headers"],
            &["occ.00005", conflict, "occ.00002", krl],
        ),
        observe(
            &["--with-headers"],
            &["occ.00000", config, "occ.00006", over_limit],
        ),
        observe(
            &["--with-headers"],
            &["occ.00007", over_config, "occ.00002", krl],
        ),
    ] {
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
    let lineage = accepted(observe(&["--with-headers"], &selected));
    let wire: Value = serde_json::from_slice(&lineage).unwrap();
    assert_eq!(wire["schema_version"], 62);
    assert_eq!(wire["format"]["samples"][2], json!("ssh_krl_header"));
    let decoded = FormatLineage::decode(&lineage).unwrap();
    assert!(decoded.format().is_prefix(2));
    assert!(!decoded.format().is_prefix(0) && !decoded.format().is_prefix(1));
    for (pointer, replacement) in [
        ("/schema_version", json!(60)),
        (
            "/ssh_config_files/scopes/0/files/1/role",
            json!("trusted_user_ca_keys"),
        ),
        ("/format/samples/2", json!("gzip_header")),
    ] {
        let mut invalid = wire.clone();
        *invalid.pointer_mut(pointer).unwrap() = replacement;
        assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());
    }
    let format = pipe(&["from-format-lineage", "snapshot"], &lineage);
    pipe(
        &[&["put-format"][..], &scope, &["configuration"]].concat(),
        &format,
    );
    pipe(
        &[&["put-format-lineage"][..], &scope, &["configuration"]].concat(),
        &lineage,
    );
    let inventory = accepted(cli(&[
        &["observe-occurrence-ssh"][..],
        &scope,
        &[
            "capture",
            keys_at,
            "public",
            "snapshot",
            "--",
            "occ.00001",
            ca,
        ],
    ]
    .concat()));
    pipe(&[&["put-ssh"][..], &scope, &["keys"]].concat(), &inventory);

    fs::write(krl, b"changed after capture").unwrap();
    let rejected = observe(&["--with-headers"], &selected);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    fs::rename(root, fixture.0.join("relocated")).unwrap();
    let report = accepted(cli(&[
        &["review-ssh-config-server-key-policy"][..],
        &scope,
        &["configuration", "keys", "report"],
    ]
    .concat()));
    let report: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(
        report["result"]["blocks"][0]["declarations"][1],
        json!({
            "role":"revoked_keys",
            "file":{"status":"selected","ordinal":2},
            "observed_format":"ssh-krl-header",
            "prefix_only":true,
        })
    );
    assert_eq!(
        report["result"]["entries"][0]["recorded_position"]["ordinal"],
        1
    );
}

#[test]
fn classifies_an_extensionless_ssh_certificate_and_traces_its_config_declaration() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let configuration = source_path.join("a-CANARY");
    let certificate = source_path.join("b-CANARY");
    fs::write(
        &configuration,
        "Host app-CANARY\nCertificateFile b-CANARY\n",
    )
    .unwrap();
    let bundle = include_str!("../../../../fixtures/ssh-certificates-v1.txt");
    fs::write(&certificate, bundle.lines().nth(1).unwrap()).unwrap();
    let [db, keys, root, configuration, certificate] = [
        &db_path,
        &keys_path,
        &source_path,
        &configuration,
        &certificate,
    ]
    .map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let at = "2099-06-02T00:00:00Z";
    let file = accepted(cli(&[
        "synthetic-format-file",
        certificate,
        "--snapshot",
        at,
    ]));
    let detected: Value = serde_json::from_slice(&file).unwrap();
    assert_eq!(detected["samples"], json!([["ssh_certificates", false]]));
    assert_eq!(detected["rule_version"], RULE_VERSION);
    assert!(FormatEvidence::from_rule_id("format.v31.ssh-certificates").is_none());
    assert!(FormatEvidence::from_rule_id("format.v32.ssh-certificates").is_some());

    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &domain,
        &["capture", "--", root],
    ]
    .concat()));
    let observe = || {
        cli(&[
            &["observe-occurrence-ssh-config-lineage"][..],
            &domain,
            &[
                "capture",
                at,
                "--base",
                root,
                "--",
                "occ.00000",
                configuration,
                "occ.00001",
                certificate,
            ],
        ]
        .concat())
    };
    let projection = accepted(observe());
    let frame: Value = serde_json::from_slice(&projection).unwrap();
    assert_eq!(
        frame["format"]["samples"],
        json!([["ssh_client_config", true], ["ssh_certificates", false]])
    );
    assert_eq!(
        frame["ssh_config_files"]["scopes"][1]["files"],
        json!([
            {"role":"certificate", "file":{"status":"selected", "occurrence":1}}
        ])
    );
    let mut invalid = frame;
    invalid["format"]["rule_version"] = json!(31);
    assert!(FormatLineage::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    let snapshot = pipe(&["from-format-lineage", "snapshot"], &projection);
    let archive = [&domain[..], &["ssh-certificate"]].concat();
    pipe(&[&["put-format"][..], &archive].concat(), &snapshot);
    pipe(
        &[&["put-format-lineage"][..], &archive].concat(),
        &projection,
    );
    let impact: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage", "impact", "sample.01"],
        &projection,
    ))
    .unwrap();
    assert_eq!(
        impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["id"] == "workload.2")
            .map(|item| &item["confirmed_path_found"])
            .collect::<Vec<_>>(),
        [&json!(false)]
    );
    fs::write(certificate, b"synthetic replacement").unwrap();
    let rejected = observe();
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    let saved = accepted(cli(&[&["get-format-lineage"][..], &archive].concat()));
    assert_eq!(
        FormatLineage::decode(&saved),
        FormatLineage::decode(&projection)
    );
}

#[test]
fn openssh_config_detects_extensionless_references_and_replays_verified_impact() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&catalog, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = root.join("a-CANARY");
    let generic = root.join("b-CANARY");
    let trust = root.join("c-CANARY");
    let marker = fixture.0.join("action-CANARY");
    fs::write(&config, format!(
        "Include \"outside-CANARY/*.conf\"\nHost app-CANARY\n  HostName host-CANARY.invalid\n  IdentityFile \"keys-CANARY/client key\"\n  Match exec \"touch {}\"\n  CertificateFile %d/cert-CANARY\n  ProxyCommand touch {}\n",
        marker.display(), marker.display(),
    )).unwrap();
    fs::write(
        &generic,
        "HOST=host-CANARY\nHOSTNAME=host-CANARY.invalid\nTOKEN=value-CANARY\n",
    )
    .unwrap();
    fs::write(
        &trust,
        "GlobalKnownHostsFile \"trust records-CANARY\" ~/.ssh/hosts-CANARY\n",
    )
    .unwrap();

    let [db, keys, root, config, generic, trust] =
        [&catalog, &keys, &root, &config, &generic, &trust].map(|p| p.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic", "client"];
    let at = "2099-06-02T00:00:00Z";
    let sampled = accepted(cli(&[
        "synthetic-format-files",
        at,
        "--profile-registry",
        "5",
        "--",
        config,
        generic,
        trust,
    ]));
    let fields: Value = serde_json::from_slice(&sampled).unwrap();
    assert_eq!(fields["rule_version"], RULE_VERSION);
    assert_eq!(fields["filename"]["profiles"], json!([null, null, null]));
    assert_eq!(
        fields["samples"],
        json!([
            ["ssh_client_config", true],
            ["assignment_text", true],
            ["ssh_client_config", false]
        ])
    );
    assert_eq!(fields["credential_value_kinds"], json!([2, 4, 0]));
    assert!(FormatSnapshot::decode(&sampled).is_some());
    let mut wrong_rule = fields.clone();
    wrong_rule["rule_version"] = json!(30);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wrong_rule).unwrap()).is_none());
    let mut wrong_kind = fields;
    wrong_kind["credential_value_kinds"][0] = json!(4);
    assert!(FormatSnapshot::decode(&serde_json::to_vec(&wrong_kind).unwrap()).is_none());

    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scope,
        &["--", root],
    ]
    .concat()));
    accepted(cli(&[
        &["observe-occurrence-formats"][..],
        &scope,
        &[
            at,
            "--",
            "occ.00000",
            "config",
            config,
            "occ.00001",
            "generic",
            generic,
            "occ.00002",
            "trust",
            trust,
        ],
    ]
    .concat()));
    let observed_ns = timestamp(at).unwrap().timestamp_nanos_opt().unwrap();
    let declarations = [(31, 0), (41, 1), (32, 2)].map(|(workload, occurrence)| {
        json!({"workload":workload,"occurrence":occurrence,"observed_ns":observed_ns,"valid_from_ns":observed_ns})
    });
    let lineage = pipe(
        &[&["lineage-snapshot"][..], &scope].concat(),
        &serde_json::to_vec(&declarations).unwrap(),
    );
    pipe(&[&["put-lineage"][..], &scope].concat(), &lineage);
    let impact = |label, options: &[&str]| {
        accepted(cli(&[
            &["capture-format-impact"][..],
            &scope,
            &[label, "--as-of", "2099-06-03T00:00:00Z"],
            options,
        ]
        .concat()))
    };
    let direct = impact("ssh-client-config", &[]);
    let report: Value = serde_json::from_slice(&direct).unwrap();
    assert_eq!(report["result"]["workloads"], json!([31, 32]));
    let references: Value =
        serde_json::from_slice(&impact("credential-value-reference", &[])).unwrap();
    assert_eq!(references["result"]["workloads"], json!([31]));
    let snapshot = impact("ssh-client-config", &["--snapshot"]);
    assert!(Snapshot::decode(&snapshot).is_some());
    fs::write(config, b"synthetic replacement").unwrap();
    assert_eq!(pipe(&["from-capture-format-impact"], &snapshot), direct);
    assert_eq!(impact("ssh-client-config", &[]), direct);
    assert!(!marker.exists());
}

#[test]
fn records_selected_openssh_file_roles_and_preserves_conditional_scopes() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = source_path.join("a-CANARY");
    let identity = source_path.join("b identity CANARY");
    let trust = source_path.join("c-CANARY");
    let include = source_path.join("d-CANARY");
    let marker = fixture.0.join("exec-CANARY");
    fs::write(&identity, b"synthetic identity target").unwrap();
    fs::write(&trust, b"synthetic trust target").unwrap();
    fs::write(&include, b"IdentityFile Included-CANARY\n").unwrap();
    fs::write(&config, format!(
        "IdentityFile \"b identity CANARY\"\nHost target-CANARY\n  IdentityFile \"b identity CANARY\"\n  CertificateFile \"{trust}\"\n  UserKnownHostsFile \"{trust}\"\n  GlobalKnownHostsFile /outside-CANARY\n  UserKnownHostsFile none\n  Include \"{include}\"\nMatch exec \"touch {marker}\"\n  IdentityFile ~/.ssh/auth-CANARY\n  CertificateFile %d/cert-CANARY\n  IdentityFile ../outside-CANARY\n  GlobalKnownHostsFile \"{trust}\"\n",
        trust = trust.display(), include = include.display(), marker = marker.display()
    )).unwrap();
    let [db, keys, root, config, identity, trust, include] = [
        &db_path,
        &keys_path,
        &source_path,
        &config,
        &identity,
        &trust,
        &include,
    ]
    .map(|p| p.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let scope = [db, keys, "domain.synthetic", "capture"];
    let archive = [db, keys, "domain.synthetic", "files"];
    let at = "2099-06-02T00:00:00Z";
    accepted(cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        &scope,
        &["--", root],
    ]
    .concat()));
    let selected = [
        "occ.00000",
        config,
        "occ.00002",
        trust,
        "occ.00001",
        identity,
        "occ.00003",
        include,
    ];
    let observe = |picked: &[&str]| {
        cli(&[
            &["observe-occurrence-ssh-config-lineage"][..],
            &scope,
            &[at, "--base", root, "--"],
            picked,
        ]
        .concat())
    };
    let snapshot = accepted(observe(&selected));
    let wire: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(wire["schema_version"], 20);
    assert_eq!(wire["recorded_sources"]["ordinals"], json!([0, 2, 1, 3]));
    let lineage = FormatLineage::decode_stored(snapshot.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(lineage.reference_count(), 4);
    let scopes = &wire["ssh_config_files"]["scopes"];
    assert_eq!(
        scopes[0],
        json!({
            "kind":"global","files":[{"role":"identity","file":{"status":"selected","occurrence":2}}],"deferred_includes":0
        })
    );
    assert_eq!(scopes[1]["kind"], "host");
    assert_eq!(scopes[1]["deferred_includes"], 1);
    assert_eq!(
        scopes[1]["files"],
        json!([
            {"role":"identity","file":{"status":"selected","occurrence":2}},
            {"role":"certificate","file":{"status":"selected","occurrence":1}},
            {"role":"user_known_hosts","file":{"status":"selected","occurrence":1}},
            {"role":"global_known_hosts","file":{"status":"unselected"}},
            {"role":"user_known_hosts","file":{"status":"empty"}}
        ])
    );
    assert_eq!(scopes[2]["kind"], "match");
    assert_eq!(
        scopes[2]["files"],
        json!([
            {"role":"identity","file":{"status":"deferred"}},
            {"role":"certificate","file":{"status":"deferred"}},
            {"role":"identity","file":{"status":"deferred"}},
            {"role":"global_known_hosts","file":{"status":"selected","occurrence":1}}
        ])
    );

    let graph = lineage.graph().unwrap();
    assert!(graph
        .graph()
        .observations
        .iter()
        .any(|evidence| evidence.subject_id == "workload.3"
            && evidence.rule_id == "synthetic.ssh-client-config-source.v1"));
    let multi = graph
        .graph()
        .observations
        .iter()
        .find(|item| item.rule_id == "synthetic.ssh-file-with-multiple-roles.v1")
        .unwrap();
    assert_eq!(multi.id, "declaration.2.00001");
    let impact: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage", "impact", "sample.01"],
        &snapshot,
    ))
    .unwrap();
    let workloads = impact["result"]["reached"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["id"].as_str().unwrap().starts_with("workload."))
        .map(|item| {
            assert_eq!(item["confirmed_path_found"], false);
            item["id"].as_str().unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(workloads, ["workload.2", "workload.3"]);

    let without_base = accepted(cli(&[
        "synthetic-ssh-config-lineage",
        at,
        config,
        "--",
        trust,
        identity,
        include,
    ]));
    let without_base: Value = serde_json::from_slice(&without_base).unwrap();
    assert_eq!(without_base["schema_version"], 19);
    assert_eq!(
        without_base["ssh_config_files"]["scopes"][0]["files"][0]["file"]["status"],
        "deferred"
    );
    assert_eq!(
        without_base["ssh_config_files"]["scopes"][1]["files"][1]["file"]["status"],
        "selected"
    );
    for (field, invalid) in [
        (
            "/ssh_config_files/scopes/0/files/0/file/occurrence",
            json!(0),
        ),
        ("/ssh_config_files/scopes/2/kind", json!("global")),
        ("/format/credential_value_kinds/0", json!(0)),
    ] {
        let mut tampered = wire.clone();
        *tampered.pointer_mut(field).unwrap() = invalid;
        assert!(
            FormatLineage::decode(&serde_json::to_vec(&tampered).unwrap()).is_none(),
            "{field}"
        );
    }

    let format = pipe(&["from-format-lineage", "snapshot"], &snapshot);
    pipe(&[&["put-format"][..], &archive].concat(), &format);
    pipe(&[&["put-format-lineage"][..], &archive].concat(), &snapshot);
    let transferred = accepted(cli(&[
        &["export-format-lineage-source"][..],
        &domain,
        &["files", "93"],
    ]
    .concat()));
    assert_eq!(
        Source::decode(&transferred).unwrap().into_lineage(),
        lineage
    );
    let coverage: Value = serde_json::from_slice(&pipe(
        &["from-format-lineage-source", "ssh-config-coverage"],
        &transferred,
    ))
    .unwrap();
    assert_eq!(coverage["result"]["source_inventory"]["scan_run"], 93);
    assert_eq!(
        coverage["result"]["ssh_config_files"],
        wire["ssh_config_files"]
    );
    assert_eq!(coverage["result"]["matched_references"], 4);

    fs::write(trust, b"changed synthetic trust target").unwrap();
    let stale = observe(&selected);
    assert_eq!(stale.status.code(), Some(1));
    assert!(stale.stdout.is_empty());
    let archived = accepted(cli(&[&["get-format-lineage"][..], &archive].concat()));
    assert_eq!(FormatLineage::decode(&archived), Some(lineage));
    assert!(!marker.exists());
}

#[test]
fn traces_known_hosts_entries_through_their_recorded_file_to_config_blocks() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source");
    for path in [&db_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = source_path.join("a-CANARY");
    let known = source_path.join("b-CANARY");
    let missing = source_path.join("c-CANARY");
    let identity = source_path.join("d-CANARY");
    let keys_fixture = include_str!("../../../../fixtures/ssh-known-hosts-v1.txt");
    let identity_entry = keys_fixture
        .lines()
        .nth(1)
        .unwrap()
        .replacen("IFhm", "IFhn", 1);
    fs::write(&config, b"UserKnownHostsFile b-CANARY\nGlobalKnownHostsFile b-CANARY c-CANARY\nHost app-CANARY\nUserKnownHostsFile b-CANARY\nGlobalKnownHostsFile ~/.ssh/CANARY\nUserKnownHostsFile none\nMatch host other-CANARY\nIdentityFile d-CANARY\n").unwrap();
    fs::write(&known, keys_fixture).unwrap();
    fs::write(&missing, b"synthetic file without inventory").unwrap();
    fs::write(&identity, &identity_entry).unwrap();
    let [db, keys, root, config, known, missing, identity] = [
        &db_path,
        &keys_path,
        &source_path,
        &config,
        &known,
        &missing,
        &identity,
    ]
    .map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let config_at = "2099-06-02T00:00:00Z";
    let keys_at = "2099-06-03T00:00:00Z";
    for capture in ["capture", "other"] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &domain,
            &[capture, "--", root],
        ]
        .concat()));
    }
    let config_snapshot = accepted(cli(&[
        &["observe-occurrence-ssh-config-lineage"][..],
        &domain,
        &[
            "capture",
            config_at,
            "--base",
            root,
            "--",
            "occ.00000",
            config,
            "occ.00003",
            identity,
            "occ.00002",
            missing,
            "occ.00001",
            known,
        ],
    ]
    .concat()));
    let format = pipe(&["from-format-lineage", "snapshot"], &config_snapshot);
    pipe(
        &[&["put-format"][..], &domain, &["configuration"]].concat(),
        &format,
    );
    pipe(
        &[&["put-format-lineage"][..], &domain, &["configuration"]].concat(),
        &config_snapshot,
    );

    let archive_keys = |capture, report| {
        let snapshot = accepted(cli(&[
            &["observe-occurrence-ssh"][..],
            &domain,
            &[
                capture,
                keys_at,
                "known-hosts",
                "snapshot",
                "--",
                "occ.00003",
                identity,
                "occ.00001",
                known,
            ],
        ]
        .concat()));
        pipe(&[&["put-ssh"][..], &domain, &[report]].concat(), &snapshot);
    };
    archive_keys("capture", "keys");
    archive_keys("other", "other-keys");
    let review = |inventory, mode| {
        cli(&[
            &["review-ssh-config-known-hosts"][..],
            &domain,
            &["configuration", inventory, mode],
        ]
        .concat())
    };
    let rejected = review("other-keys", "snapshot");
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());

    let snapshot = accepted(review("keys", "snapshot"));
    let decoded = Review::decode(&snapshot).unwrap();
    let report = accepted(review("keys", "report"));
    assert_eq!(
        pipe(&["from-ssh-config-known-hosts", "report"], &snapshot),
        report
    );
    let report: Value = serde_json::from_slice(&report).unwrap();
    let result = &report["result"];
    assert_eq!(
        result["blocks"][0]["declarations"],
        json!([
            {"role":"user_known_hosts","file":{"status":"inventoried","ordinal":1}},
            {"role":"global_known_hosts","file":{"status":"inventoried","ordinal":1}},
            {"role":"global_known_hosts","file":{"status":"selected","ordinal":2}}
        ])
    );
    assert_eq!(
        result["blocks"][1]["declarations"][1]["file"]["status"],
        "deferred"
    );
    assert_eq!(
        result["blocks"][1]["declarations"][2]["file"]["status"],
        "disabled"
    );
    assert_eq!(result["blocks"][2]["declarations"], json!([]));
    assert_eq!(
        result["entries"][2]["recorded_position"],
        json!({"ordinal":1,"line":3})
    );
    assert_eq!(result["entries"][2]["host_role"], "cert_authority");
    assert_eq!(result["entries"][3]["host_role"], "revoked");
    assert_eq!(result["entries"][3]["hashed_host"], true);
    assert_eq!(
        decoded
            .graph()
            .unwrap()
            .graph()
            .relationships
            .iter()
            .filter(|edge| { edge.from_id == "workload.1" && edge.to_id == "file.00001" })
            .count(),
        1
    );
    let impacted = |key, at| {
        let reply: Value = serde_json::from_slice(&pipe(
            &["from-ssh-config-known-hosts", "impact", key, "--as-of", at],
            &snapshot,
        ))
        .unwrap();
        reply["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["id"].as_str().unwrap().starts_with("workload."))
            .map(|item| {
                assert_eq!(item["confirmed_path_found"], false);
                item["id"].as_str().unwrap().to_owned()
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(impacted("key.01", keys_at), ["workload.1", "workload.2"]);
    assert!(impacted("key.01", config_at).is_empty());
    assert!(impacted("key.00", keys_at).is_empty());
    let mut tampered: Value = serde_json::from_slice(&snapshot).unwrap();
    tampered["inventory"]["recorded_sources"]["capture"]["sequence"] = json!(903);
    let rejected = pipe_output(
        &["from-ssh-config-known-hosts", "report"],
        &serde_json::to_vec(&tampered).unwrap(),
    );
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    fs::write(known, b"synthetic replacement").unwrap();
    assert_eq!(accepted(review("keys", "snapshot")), snapshot);
}

#[test]
fn compares_known_hosts_markers_and_declared_blocks_across_recorded_captures() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let early_path = fixture.0.join("early");
    let late_path = fixture.0.join("late");
    for path in [&db_path, &early_path, &late_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let early_config = early_path.join("a-CANARY");
    let early_known = early_path.join("c-CANARY");
    let late_config = late_path.join("b-CANARY");
    let late_known = late_path.join("a-CANARY");
    let late_empty = late_path.join("c-CANARY");
    let late_unused = late_path.join("d-CANARY");
    let lines = include_str!("../../../../fixtures/ssh-known-hosts-v1.txt")
        .lines()
        .collect::<Vec<_>>();
    fs::write(&early_config, "Host app-CANARY\nUserKnownHostsFile c-CANARY\nMatch host other-CANARY\nGlobalKnownHostsFile none\n").unwrap();
    fs::write(&late_config, "Match host other-CANARY\nUserKnownHostsFile none\nHost app-CANARY\nGlobalKnownHostsFile a-CANARY c-CANARY\nUserKnownHostsFile a-CANARY\n").unwrap();
    fs::write(
        &early_known,
        format!("{}\n{}\n", lines[1], lines[1].replacen("IFhm", "IFhn", 1)),
    )
    .unwrap();
    fs::write(
        &late_known,
        format!("{}\n{}\n", lines[3], lines[1].replacen("IFhm", "IFho", 1)),
    )
    .unwrap();
    fs::write(&late_empty, "# empty known hosts CANARY\n").unwrap();
    fs::write(&late_unused, format!("{}\n", lines[2])).unwrap();

    let [db, keys, early, late, early_config, early_known, late_config, late_known, late_empty, late_unused] =
        [
            &db_path,
            &keys_path,
            &early_path,
            &late_path,
            &early_config,
            &early_known,
            &late_config,
            &late_known,
            &late_empty,
            &late_unused,
        ]
        .map(|path| path.to_str().unwrap());
    let domain = [db, keys, "domain.synthetic"];
    let early_at = "2099-06-02T00:00:00Z";
    let late_at = "2099-06-03T00:00:00Z";
    let late_configuration_at = "2099-06-04T00:00:00Z";
    let compared_at = "2099-06-05T00:00:00Z";
    for (run, root) in [("early", early), ("late", late)] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &domain,
            &[run, "--", root],
        ]
        .concat()));
    }

    for (run, root, at, report, selection) in [
        (
            "early",
            early,
            early_at,
            "config-a",
            &["occ.00000", early_config, "occ.00001", early_known][..],
        ),
        (
            "late",
            late,
            late_configuration_at,
            "config-b",
            &[
                "occ.00001",
                late_config,
                "occ.00002",
                late_empty,
                "occ.00000",
                late_known,
            ][..],
        ),
    ] {
        let frame = accepted(cli(&[
            &["observe-occurrence-ssh-config-lineage"][..],
            &domain,
            &[run, at, "--base", root, "--"],
            selection,
        ]
        .concat()));
        let format = pipe(&["from-format-lineage", "snapshot"], &frame);
        pipe(&[&["put-format"][..], &domain, &[report]].concat(), &format);
        pipe(
            &[&["put-format-lineage"][..], &domain, &[report]].concat(),
            &frame,
        );
    }
    let pair = accepted(cli(&[
        &["compare-occurrence-ssh"][..],
        &domain,
        &[
            "early",
            early_at,
            "late",
            late_at,
            compared_at,
            "known-hosts",
            "snapshot",
            "--",
            "occ.00001",
            early_known,
            "--",
            "occ.00002",
            late_empty,
            "occ.00003",
            late_unused,
            "occ.00000",
            late_known,
        ],
    ]
    .concat()));
    pipe(&[&["put-ssh"][..], &domain, &["pair"]].concat(), &pair);
    let export = |earlier, later| {
        cli(&[
            &["export-ssh-pair-source"][..],
            &domain,
            &["pair", earlier, later],
        ]
        .concat())
    };
    let frame = accepted(export("71", "72"));
    let source = PairSource::decode(&frame).unwrap();
    assert_eq!(source.scans().map(|(run, _)| run), [71, 72]);
    assert_eq!(Some(source.pair()), SshSnapshot::decode(&pair).as_ref());
    let refused = export("71", "71");
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    let compare = |a, b, mode| {
        cli(&[
            &["compare-ssh-config-known-hosts"][..],
            &domain,
            &[a, b, "pair", mode],
        ]
        .concat())
    };
    for (a, b) in [("config-b", "config-a"), ("config-a", "config-a")] {
        let rejected = compare(a, b, "snapshot");
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
    let snapshot = accepted(compare("config-a", "config-b", "snapshot"));
    let decoded = Comparison::decode(&snapshot).unwrap();
    assert_eq!(
        decoded.encode().unwrap(),
        snapshot.strip_suffix(b"\n").unwrap()
    );
    let report = accepted(compare("config-a", "config-b", "report"));
    let offline = "from-ssh-config-known-hosts-comparison";
    assert_eq!(pipe(&[offline, "report"], &snapshot), report);
    let report: Value = serde_json::from_slice(&report).unwrap();
    let result = &report["result"];
    assert_eq!(result["earlier"]["configuration_ordinal"], 0);
    assert_eq!(result["later"]["configuration_ordinal"], 1);
    assert_eq!(
        result["later"]["blocks"][2]["declarations"][1]["file"],
        json!({"status":"inventoried", "ordinal":2})
    );
    assert_eq!(
        result["keys"][0],
        json!({
            "asset":"key.00",
            "earlier":{"entries":1,"referenced_entries":1,"blocks":["workload.earlier.2"],"referenced_markers":{"key":1}},
            "later":{"entries":2,"referenced_entries":1,"blocks":["workload.later.3"],"referenced_markers":{"revoked":1}}
        })
    );
    assert_eq!(result["keys"][1]["later"]["entries"], 0);
    assert_eq!(result["keys"][2]["earlier"]["entries"], 0);
    let impact: Value =
        serde_json::from_slice(&pipe(&[offline, "impact", "key.00"], &snapshot)).unwrap();
    assert_eq!(
        impact["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["id"].as_str().unwrap().starts_with("workload."))
            .map(|item| {
                assert_eq!(item["confirmed_path_found"], false);
                item["id"].as_str().unwrap()
            })
            .collect::<Vec<_>>(),
        ["workload.earlier.2", "workload.later.3"]
    );
    assert!(decoded.graph().unwrap().node("file.later.00002").is_some());
    let before_later_configuration: Value = serde_json::from_slice(&pipe(
        &[offline, "impact", "key.00", "--as-of", late_at],
        &snapshot,
    ))
    .unwrap();
    assert_eq!(
        before_later_configuration["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["id"].as_str().filter(|id| id.starts_with("workload.")))
            .collect::<Vec<_>>(),
        ["workload.earlier.2"]
    );
    let mut invalid: Value = serde_json::from_slice(&snapshot).unwrap();
    invalid["key_pair"]["observed_at"] = json!(late_at);
    let rejected = pipe_output(&[offline, "report"], &serde_json::to_vec(&invalid).unwrap());
    assert_eq!(rejected.status.code(), Some(1));
    assert!(rejected.stdout.is_empty());
    fs::write(early_known, "synthetic replacement").unwrap();
    fs::write(late_known, "synthetic replacement").unwrap();
    assert_eq!(
        accepted(compare("config-a", "config-b", "snapshot")),
        snapshot
    );
}

#[test]
fn compares_authorized_key_inventory_and_file_declarations_at_two_capture_times() {
    use ds_domain::ssh::configuration::comparison::{Comparison, ComparisonKind};

    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let db_path = fixture.0.join("catalog");
    let early = fixture.0.join("early");
    let late = fixture.0.join("late");
    for path in [&db_path, &early, &late] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [early_config, early_keys] = ["a-CANARY", "b-CANARY"].map(|name| early.join(name));
    let [unused, late_config, late_keys, empty] =
        ["a-CANARY", "b-CANARY", "c-CANARY", "d-CANARY"].map(|name| late.join(name));
    let key = include_str!("../../../../fixtures/ssh-public-v1.txt")
        .lines()
        .find(|line| line.starts_with("ssh-"))
        .unwrap();
    let removed = key.replacen("IFhm", "IFhn", 1);
    let added = key.replacen("IFhm", "IFho", 1);
    fs::write(
        &early_config,
        "AuthorizedKeysFile b-CANARY\nMatch User before-CANARY\nAuthorizedKeysFile none\n",
    )
    .unwrap();
    fs::write(&late_config, "AuthorizedKeysFile none\nMatch User after-CANARY\nAuthorizedKeysFile c-CANARY d-CANARY %h/CANARY\n").unwrap();
    fs::write(&early_keys, format!("restrict {key}\n{removed}\n")).unwrap();
    fs::write(
        &late_keys,
        format!("# synthetic\n{key}\nrestrict {added}\n"),
    )
    .unwrap();
    fs::write(&unused, format!("{key}\n")).unwrap();
    fs::write(&empty, "# empty-CANARY\n").unwrap();

    let [db, keys, early, late, early_config, early_keys, unused, late_config, late_keys, empty] =
        [
            &db_path,
            &keys_path,
            &early,
            &late,
            &early_config,
            &early_keys,
            &unused,
            &late_config,
            &late_keys,
            &empty,
        ]
        .map(|path| path.to_str().unwrap());
    let scope = [db, keys, "domain.synthetic"];
    let early_at = "2099-06-02T00:00:00Z";
    let later_keys_at = "2099-06-03T00:00:00Z";
    let later_config_at = "2099-06-04T00:00:00Z";
    let compared_at = "2099-06-05T00:00:00Z";
    for (run, root, at, report, selection) in [
        (
            "early",
            early,
            early_at,
            "config-a",
            &["occ.00000", early_config, "occ.00001", early_keys][..],
        ),
        (
            "late",
            late,
            later_config_at,
            "config-b",
            &[
                "occ.00001",
                late_config,
                "occ.00002",
                late_keys,
                "occ.00003",
                empty,
            ][..],
        ),
    ] {
        accepted(cli(&[
            &["scan", "--summary", "--record-move-evidence", "--save"][..],
            &scope,
            &[run, "--", root],
        ]
        .concat()));
        let lineage = accepted(cli(&[
            &["observe-occurrence-ssh-config-lineage"][..],
            &scope,
            &[run, at, "--base", root, "--"],
            selection,
        ]
        .concat()));
        let format = pipe(&["from-format-lineage", "snapshot"], &lineage);
        pipe(&[&["put-format"][..], &scope, &[report]].concat(), &format);
        pipe(
            &[&["put-format-lineage"][..], &scope, &[report]].concat(),
            &lineage,
        );
    }
    let pair = accepted(cli(&[
        &["compare-occurrence-ssh"][..],
        &scope,
        &[
            "early",
            early_at,
            "late",
            later_keys_at,
            compared_at,
            "authorized-keys",
            "snapshot",
            "--",
            "occ.00001",
            early_keys,
            "--",
            "occ.00000",
            unused,
            "occ.00002",
            late_keys,
            "occ.00003",
            empty,
        ],
    ]
    .concat()));
    pipe(&[&["put-ssh"][..], &scope, &["pair"]].concat(), &pair);

    let compare = |command, earlier, later, mode| {
        cli(&[&[command][..], &scope, &[earlier, later, "pair", mode]].concat())
    };
    let command = "compare-ssh-config-authorized-keys";
    let reopen = "from-ssh-config-authorized-keys-comparison";
    let snapshot = accepted(compare(command, "config-a", "config-b", "snapshot"));
    let decoded = Comparison::decode_for(ComparisonKind::AuthorizedKeys, &snapshot).unwrap();
    assert_eq!(decoded.encode().unwrap(), snapshot[..snapshot.len() - 1]);
    let mut invalid: Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(invalid["schema_version"], 2);
    invalid["schema_version"] = json!(1);
    for rejected in [
        compare(command, "config-b", "config-a", "snapshot"),
        compare(
            "compare-ssh-config-known-hosts",
            "config-a",
            "config-b",
            "snapshot",
        ),
        pipe_output(
            &["from-ssh-config-known-hosts-comparison", "report"],
            &snapshot,
        ),
        pipe_output(&[reopen, "report"], &serde_json::to_vec(&invalid).unwrap()),
    ] {
        assert_eq!(rejected.status.code(), Some(1));
        assert!(rejected.stdout.is_empty());
    }
    let report = accepted(compare(command, "config-a", "config-b", "report"));
    assert_eq!(pipe(&[reopen, "report"], &snapshot), report);
    let result: Value = serde_json::from_slice::<Value>(&report).unwrap()["result"].clone();
    assert_eq!(
        result["later"]["authorized_keys_observed_at"],
        later_keys_at
    );
    assert_eq!(
        result["later"]["blocks"][1]["declarations"][1]["file"],
        json!({
            "status":"inventoried", "ordinal":3
        })
    );
    assert_eq!(
        result["keys"][0],
        json!({
            "asset":"key.00",
            "earlier":{"entries":1,"referenced_entries":1,"blocks":["workload.earlier.1"],
                "referenced_markers":{},"entries_with_options":1,"referenced_entries_with_options":1},
            "later":{"entries":2,"referenced_entries":1,"blocks":["workload.later.2"],
                "referenced_markers":{},"entries_with_options":0,"referenced_entries_with_options":0}
        })
    );
    assert_eq!(result["keys"][1]["later"]["entries"], 0);
    assert_eq!(result["keys"][2]["earlier"]["entries"], 0);
    assert_eq!(
        result["keys"][2]["later"]["referenced_entries_with_options"],
        1
    );
    let reached = |at| {
        let view: Value = serde_json::from_slice(&pipe(
            &[reopen, "impact", "key.00", "--as-of", at],
            &snapshot,
        ))
        .unwrap();
        view["result"]["reached"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|row| {
                let id = row["id"].as_str().unwrap();
                if id.starts_with("workload.") {
                    assert_eq!(row["confirmed_path_found"], false);
                    return Some(id.to_owned());
                }
                None
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(reached(later_keys_at), ["workload.earlier.1"]);
    assert_eq!(
        reached(compared_at),
        ["workload.earlier.1", "workload.later.2"]
    );

    fs::rename(early, fixture.0.join("relocated-early")).unwrap();
    fs::rename(late, fixture.0.join("relocated-late")).unwrap();
    assert_eq!(
        accepted(compare(command, "config-a", "config-b", "snapshot")),
        snapshot
    );
}
