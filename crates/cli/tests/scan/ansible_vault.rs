use super::{cli, fs, Command, Fixture};
use ds_domain::{
    formats::lineage::{ansible_vault_workloads::Review, transfer::Source, FormatLineage},
    graph::{timestamp, Confidence},
};
use serde_json::json;
use std::{io::Write, os::unix::fs::DirBuilderExt, process::Stdio};

fn pipe(args: &[&str], input: &[u8]) -> Vec<u8> {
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
    assert!(!String::from_utf8_lossy(&output.stdout).contains("CANARY"));
    output.stdout
}

#[test]
fn recorded_vault_yaml_replays_each_declared_password_source_after_the_files_move() {
    let fixture = Fixture::new();
    let keys = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let root = fixture.0.join("source");
    for path in [&catalog, &root] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let config = root.join("a-config-CANARY");
    let first = root.join("b-team-CANARY");
    let second = root.join("c-prod-CANARY");
    let yaml = root.join("d-vars-CANARY");
    fs::write(&config, "[defaults]\nvault_identity_list = team-CANARY@./b-team-CANARY, prod-CANARY@./c-prod-CANARY\n").unwrap();
    fs::write(&first, "synthetic-CANARY").unwrap();
    fs::write(&second, "synthetic-CANARY").unwrap();
    let scalar = |key, id| {
        format!(
            "{key}: !vault |\n  $ANSIBLE_VAULT;1.2;AES256;{id}\n  {}\n",
            "a".repeat(80)
        )
    };
    fs::write(
        &yaml,
        [
            scalar("first", "team-CANARY"),
            scalar("second", "prod-CANARY"),
            scalar("repeat", "team-CANARY"),
        ]
        .concat(),
    )
    .unwrap();

    let path = |index: usize| {
        [&catalog, &keys, &root, &config, &first, &second, &yaml][index]
            .to_str()
            .unwrap()
    };
    let domain = [path(0), path(1), "domain.synthetic"];
    let scan = [&domain[..], &["ansible-scan"]].concat();
    let archive = [&domain[..], &["ansible-report"]].concat();
    let report_date = "2099-06-03T00:00:00Z";
    let scanned = cli(&[
        &["scan", "--summary", "--record-move-evidence", "--save"][..],
        scan.as_slice(),
        &["--", path(2)],
    ]
    .concat());
    assert!(scanned.status.success(), "{scanned:?}");
    let recorded = pipe(
        &[
            &["observe-occurrence-ansible-vault-lineage"][..],
            scan.as_slice(),
            &[
                report_date,
                "--base",
                path(2),
                "--",
                "occ.00000",
                path(3),
                "occ.00001",
                path(4),
                "occ.00002",
                path(5),
                "occ.00003",
                path(6),
            ],
        ]
        .concat(),
        b"",
    );
    let lineage = FormatLineage::decode(&recorded).unwrap();
    assert_eq!(lineage.recorded_sources().unwrap().ordinals, [0, 1, 2, 3]);
    let declarations = &lineage.ansible_vault_files().unwrap().declarations;
    assert_eq!(declarations.len(), 2);
    assert!(declarations
        .iter()
        .all(|declaration| declaration.vaults == [3]));
    let format = pipe(&["from-format-lineage", "snapshot"], &recorded);
    pipe(&[&["put-format"][..], &archive].concat(), &format);
    pipe(&[&["put-format-lineage"][..], &archive].concat(), &recorded);
    let at = timestamp(report_date)
        .unwrap()
        .timestamp_nanos_opt()
        .unwrap();
    let references = serde_json::to_vec(&json!([
        {"workload":18,"occurrence":3,"observed_ns":at,"valid_from_ns":at}
    ]))
    .unwrap();
    let batch = pipe(&[&["lineage-snapshot"][..], &scan].concat(), &references);
    pipe(&[&["put-lineage"][..], &scan].concat(), &batch);
    fs::rename(&root, fixture.0.join("moved")).unwrap();

    let saved = pipe(&[&["get-format-lineage"][..], &archive].concat(), b"");
    assert_eq!(FormatLineage::decode(&saved).unwrap(), lineage);
    let exported = pipe(
        &[&["export-format-lineage-source"][..], &archive, &["81"]].concat(),
        b"",
    );
    assert_eq!(Source::decode(&exported).unwrap().lineage(), &lineage);
    let snapshot = pipe(
        &[
            &["review-ansible-vault-workloads"][..],
            &archive,
            &["--snapshot"],
        ]
        .concat(),
        br#"{"schema_version":1,"references_through":1}"#,
    );
    let review = Review::decode(&snapshot).unwrap();
    let report = review.report().unwrap();
    let mixed = report.files.iter().find(|file| file.ordinal == 3).unwrap();
    assert_eq!(mixed.settings.len(), 2);
    assert!(mixed
        .settings
        .iter()
        .all(|setting| setting.role == "vault-yaml"));
    assert_eq!(mixed.declarations.active[0].workload(), 18);
    let graph = review.graph().unwrap();
    for id in ["ansible-vault-file.03.01", "ansible-vault-file.03.02"] {
        assert!(graph
            .graph()
            .relationships
            .iter()
            .any(|edge| edge.id == id && edge.confidence == Confidence::Inferred));
    }
    assert!(cli(&[&["verify"][..], &domain].concat()).status.success());
}
