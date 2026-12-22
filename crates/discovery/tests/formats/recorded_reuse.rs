use ds_discovery::{credential_reuse::compare_recorded_files, formats::MAX_INPUT};
use ds_domain::credential_reuse::{
    CredentialKind,
    CredentialKind::{Password, Token},
};
use ds_isolation::{FileVersion, OfflineGuard};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{self, Command, Stdio},
};

const FIXTURES: &[(&str, &[u8])] = &[
    ("json", br#"{"password":" CANARY "}"#),
    ("assignments", b"ACCESS_TOKEN=CANARY"),
    (
        "properties-password",
        b"javax.net.ssl.keyStore=fixture.jks\njavax.net.ssl.keyStorePassword=\\ CA\\u004eARY\\ ",
    ),
    ("properties-token", b"app.api.token=CA\\\r\n  \\u004eARY"),
    ("different-spaces", br#"{"password":"CANARY"}"#),
    (
        "ambiguous",
        b"app.smtp.password=CANARY\napp.db.password=CANARY",
    ),
    ("reference", b"app.smtp.password=${SYNTHETIC_REFERENCE}"),
];

fn paths(root: &Path) -> Vec<PathBuf> {
    FIXTURES.iter().map(|(name, _)| root.join(name)).collect()
}

fn indices(case: &str) -> &'static [usize] {
    match case {
        "equal" => &[0, 1, 2, 3, 4],
        "ambiguous" => &[0, 5],
        "reference" => &[0, 6],
        "changed" => &[0, 2],
        _ => panic!("unknown recorded reuse test case"),
    }
}

fn kinds(case: &str) -> &'static [CredentialKind] {
    if case == "equal" {
        &[Password, Token, Password, Token, Password]
    } else {
        &[Password, Password]
    }
}

pub fn check() {
    let exe = std::env::current_exe().unwrap();
    let packaged_cli = std::env::args_os().nth(2);
    let root = exe
        .parent()
        .unwrap()
        .join(format!("ds-property-reuse-{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let files = paths(&root);
    for (path, (_, data)) in files.iter().zip(FIXTURES) {
        fs::write(path, data).unwrap();
    }
    let guard = OfflineGuard::enter().unwrap();
    for case in ["equal", "ambiguous", "reference", "changed"] {
        let versions: Vec<_> = indices(case)
            .iter()
            .map(|&index| {
                guard
                    .inspect_local_file_version(&files[index], MAX_INPUT)
                    .unwrap()
            })
            .collect();
        if case == "changed" {
            fs::write(&files[2], b"app.smtp.password=changed").unwrap();
        }
        let mut command = if let Some(cli) = &packaged_cli {
            let mut command = Command::new(cli);
            command
                .arg("__recorded-reuse-worker")
                .arg(if case == "equal" { "2" } else { "1" });
            for (&index, kind) in indices(case).iter().zip(kinds(case)) {
                command.arg(kind.label()).arg(&files[index]);
            }
            command
        } else {
            let mut command = Command::new(&exe);
            command.arg("--recorded-reuse-child").arg(case).arg(&root);
            command
        };
        let mut child = command
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        FileVersion::write_selection_to(&versions, child.stdin.take().unwrap()).unwrap();
        let output = child.wait_with_output().unwrap();
        if packaged_cli.is_none() {
            assert!(output.status.success(), "{case}: {:?}", output.status);
            assert!(output.stdout.is_empty() && output.stderr.is_empty());
        } else if case == "equal" {
            assert!(output.status.success() && output.stderr.is_empty());
            assert_eq!(output.stdout, b"[0,1,0,1,4]\n");
        } else {
            assert_eq!(output.status.code(), Some(1));
            assert!(output.stdout.is_empty());
        }
    }
    fs::remove_dir_all(root).unwrap();
}

pub fn worker() {
    let case = std::env::args().nth(2).unwrap();
    let files = paths(Path::new(&std::env::args_os().nth(3).unwrap()));
    let selected: Vec<_> = indices(&case).iter().map(|&index| &files[index]).collect();
    let guard = OfflineGuard::enter().unwrap();
    guard.require_snapshot_output().unwrap();
    let selection = guard
        .restrict_to_versioned_local_files(&selected, MAX_INPUT)
        .unwrap();
    if case == "equal" {
        assert_eq!(
            compare_recorded_files(selection, kinds(&case), 2),
            Some(vec![0, 1, 0, 1, 4])
        );
    } else {
        assert!(compare_recorded_files(selection, &[Password, Password], 1).is_none());
    }
}
