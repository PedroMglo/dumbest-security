//! Dedicated computation worker. No test harness threads or I/O after sealing.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::formats::{classify, Format::*, Hint, MAX_INPUT};
    let cases: &[(&[u8], _, bool)] = &[
        (br#"{"token":"SYNTHETIC-CANARY"}"#, JsonObject, true),
        (
            br#"{"user":"token","metadata":{"id":1}}"#,
            JsonObject,
            false,
        ),
        (br#"{"pass\u0077ord":null}"#, JsonObject, true),
        (br#"{"token":}"#, Malformed, false),
        (br#"{"token":1} trailing"#, Malformed, false),
        (b"export API_KEY=SYNTHETIC-CANARY", AssignmentText, true),
        (b"# token=synthetic\nname=demo", AssignmentText, false),
        (b"-----BEGIN CERTIFICATE-----\n", CertificateArmor, false),
        (
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            PrivateKeyArmor,
            false,
        ),
        (b"-----BEGIN PGP MESSAGE-----", OpenPgpArmor, false),
        (b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5", KdbxHeader, false),
        (b"SQLite format 3\0", SqliteHeader, false),
        (b"PK\x03\x04", ZipHeader, false),
        (b"\x1f\x8b\x08", GzipHeader, false),
        (b"\xff", Opaque, false),
        (b"\0token=synthetic", Opaque, false),
        (b"unknown", OtherText, false),
        (&[b'a'; MAX_INPUT + 1], Limit, false),
    ];
    let guard = ds_isolation::OfflineGuard::enter()
        .unwrap()
        .restrict_to_memory()
        .unwrap();
    for &(input, format, potential_credential_field) in cases {
        let hint = classify(&guard, input);
        assert_eq!(
            hint,
            Hint {
                format,
                potential_credential_field
            }
        );
        assert!(!format!("{hint:?}").contains("CANARY"));
    }
    assert!(std::fs::File::open(".").is_err());
    // Creation only, no endpoint.
    assert_eq!(
        unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    assert!(ds_isolation::OfflineGuard::enter().is_err());
}
