use super::{cli, fs, query, Fixture};
use ds_domain::{
    formats::occurrence_review::Page,
    snapshot::{Profile, Snapshot, DOMAIN},
};
use serde_json::json;
use std::os::unix::fs::DirBuilderExt;

#[test]
fn routes_revocation_lists_and_pkcs7_independently_of_verified_content() {
    let fixture = Fixture::new();
    let keys_path = fixture.keys();
    let catalog = fixture.0.join("catalog");
    let source = fixture.0.join("source");
    for path in [&catalog, &source] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    let [base, db, keys] = [&source, &catalog, &keys_path].map(|path| path.to_str().unwrap());
    let scope = [db, keys, DOMAIN];
    let header = [b"SSHKRL\n\0\0\0\0\x01".as_slice(), &[0u8; 32]].concat();
    for (name, contents) in [
        (
            "00-wrong.CRL",
            br#"{"token":"SYNTHETIC-CANARY"}"#.as_slice(),
        ),
        ("01-ssh.KRL", &header),
        ("02-bundle.P7C", b"-----BEGIN PKCS7-----\n"),
        ("03-noextension", &header),
        ("04-bundle.p7b.bak", b"synthetic backup"),
    ] {
        fs::write(source.join(name), contents).unwrap();
    }
    let capture = |name, flags: &[&str]| {
        let summary = query(
            &[
                &["scan", "--summary", "--record-move-evidence"][..],
                flags,
                &["--save"],
                &scope,
                &[name, "--", base],
            ]
            .concat(),
        );
        assert_eq!(summary["unique_candidates"], 5);
        assert_eq!(summary["content_examined"], false);
    };
    let snapshot = |name| {
        let output = cli(&[&["snapshot"][..], &scope, &[name]].concat());
        assert!(output.status.success() && output.stderr.is_empty());
        output.stdout
    };
    capture("legacy", &["--profile-registry", "7"]);
    capture("current", &[]);
    let legacy_bytes = snapshot("legacy");
    let current_bytes = snapshot("current");
    let legacy = Snapshot::decode(&legacy_bytes).unwrap();
    let current = Snapshot::decode(&current_bytes).unwrap();
    assert_eq!(legacy.summary().profile_registry_version, 7);
    assert_eq!(current.summary().profile_registry_version, 8);
    for (ordinal, earlier, later) in [
        (0, Profile::CryptoMaterial, Profile::X509RevocationList),
        (1, Profile::UnprofiledFile, Profile::SshRevocationList),
        (2, Profile::CryptoMaterial, Profile::Pkcs7Bundle),
        (3, Profile::UnprofiledFile, Profile::UnprofiledFile),
        (4, Profile::Archive, Profile::Archive),
    ] {
        assert_eq!(legacy.profile_at(ordinal), Some(earlier));
        assert_eq!(current.profile_at(ordinal), Some(later));
    }
    let mut invalid: serde_json::Value = serde_json::from_slice(&current_bytes).unwrap();
    invalid["summary"]["profile_registry_version"] = json!(7);
    assert!(Snapshot::decode(&serde_json::to_vec(&invalid).unwrap()).is_none());

    for (profile, evidence, ordinal) in [
        (Profile::X509RevocationList, "json-object", 0),
        (Profile::SshRevocationList, "ssh-krl-header", 1),
        (Profile::Pkcs7Bundle, "pkcs7-armor", 2),
        (Profile::UnprofiledFile, "ssh-krl-header", 3),
    ] {
        query(
            &[
                &["observe-pending-formats"][..],
                &scope,
                &[
                    "current",
                    "2099-06-02T00:00:00Z",
                    profile.label(),
                    "--all",
                    "--profile",
                    profile.label(),
                    "--",
                    base,
                ],
            ]
            .concat(),
        );
        let rows = cli(&[
            &["review-occurrence-formats"][..],
            &scope,
            &[
                "current",
                "--profile",
                profile.label(),
                "--evidence",
                evidence,
            ],
        ]
        .concat());
        assert!(rows.status.success() && rows.stderr.is_empty());
        let page = Page::decode(&rows.stdout).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].position.ordinal, ordinal);
    }
    fs::rename(&source, fixture.0.join("moved")).unwrap();
    assert_eq!(snapshot("legacy"), legacy_bytes);
    assert_eq!(snapshot("current"), current_bytes);
}
