use super::{cli, fs, query, Command, Fixture};
use ds_domain::formats::occurrence_review::transfer::{archive::Page, BATCH_SIZE};
use std::{os::unix::fs::DirBuilderExt, process::Stdio};

#[test]
fn archive_pages_keep_all_revisions_at_the_original_source_cutoff() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog_path = fixture.0.join("catalog");
    let source_path = fixture.0.join("source");
    for path in [&catalog_path, &source_path] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let candidates = BATCH_SIZE + 4;
    for ordinal in 0..candidates {
        fs::write(
            source_path.join(format!("{ordinal:03}-CANARY")),
            br#"{"token":"fixture-CANARY"}"#,
        )
        .unwrap();
    }
    let [catalog, keys, source] =
        [&catalog_path, &keys_path, &source_path].map(|path| path.to_str().unwrap());
    let domain = "domain.synthetic";
    query(&[
        "capture-formats",
        catalog,
        keys,
        domain,
        "scope",
        "sample",
        "--",
        source,
    ]);
    query(&["scan", "--save", catalog, keys, domain, "metadata", source]);
    let target = source_path.join(format!("{:03}-CANARY", BATCH_SIZE - 1));
    let add_revision = |id| {
        query(&[
            "observe-occurrence-formats",
            catalog,
            keys,
            domain,
            "scope",
            "2099-06-02T00:00:00Z",
            "--",
            "occ.00127",
            id,
            target.to_str().unwrap(),
        ]);
    };
    add_revision("boundary");
    let export = [
        "export-occurrence-format-page",
        catalog,
        keys,
        domain,
        "scope",
    ];
    let read = |flags: &[&str]| {
        let out = cli(&[export.as_slice(), flags].concat());
        assert!(out.status.success(), "{out:?}");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(!text.contains("CANARY") && !text.contains("path_hex"));
        Page::decode(&out.stdout).unwrap()
    };
    let first = read(&[]);
    let cutoff = first.through();
    assert_eq!(cutoff, (candidates + 1) as i64);
    assert_eq!(first.observations().len(), BATCH_SIZE);
    let cursor = first.next_after().unwrap();
    assert_eq!(cursor.ordinal, 127);
    assert_eq!(cursor.source_sequence, 128);

    add_revision("after-boundary");
    fs::rename(&source_path, fixture.0.join("moved-synthetic-source")).unwrap();
    let cutoff_arg = cutoff.to_string();
    let next = read(&["--through", &cutoff_arg, "--after", "127", "128"]);
    assert_eq!(next.after(), Some(cursor));
    assert_eq!(next.next_after(), None);
    assert_eq!(
        next.observations()
            .iter()
            .map(|row| (row.ordinal, row.source_sequence))
            .collect::<Vec<_>>(),
        [(127, 133), (128, 129), (129, 130), (130, 131), (131, 132)]
    );
    assert_eq!(read(&["--through", &cutoff_arg]), first);
    assert_eq!(
        read(&["--through", &cutoff_arg, "--after", "131", "132"])
            .observations()
            .len(),
        0
    );
    let metadata = cli(&[
        "export-occurrence-format-page",
        catalog,
        keys,
        domain,
        "metadata",
    ]);
    assert!(metadata.status.success(), "{metadata:?}");
    assert!(Page::decode(&metadata.stdout)
        .unwrap()
        .observations()
        .is_empty());
    for flags in [
        &["--after", "127", "128"][..],
        &["--through", &cutoff_arg, "--after", "126", "128"],
        &["--through", &cutoff_arg, "--after", "127", "134"],
    ] {
        let out = cli(&[export.as_slice(), flags].concat());
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
    }
    let destination = fixture.0.join("refused-export");
    let refused = Command::new(env!("CARGO_BIN_EXE_dumbest-security"))
        .args(export)
        .stdout(fs::File::create(&destination).unwrap())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(refused.code(), Some(1));
    assert_eq!(fs::metadata(destination).unwrap().len(), 0);
}
