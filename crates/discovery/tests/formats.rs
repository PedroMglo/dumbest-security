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
        (
            br#"[{"nested":[{"token":"SYNTHETIC-CANARY"}]}]"#,
            JsonArray,
            true,
        ),
        (br#"{"a":[1,2.0,-2,true,null,"secret"]}"#, JsonObject, false),
        (br#"{"a":{"secret":true},"a":2}"#, Malformed, false),
        (br#"{"secret":"x","\u0073ecret":2}"#, Malformed, false),
        (br#"[{"secret":"x"},]"#, Malformed, false),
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
        (b"service:\n  - token: SYNTHETIC-CANARY", Yaml, true),
        (b"---\nitems: [secret, token, password]\n", Yaml, false),
        (b"token: disabled\ntoken: synthetic", Malformed, false),
        (b"a: &ref {secret: synthetic}\nb: *ref", Malformed, false),
        (b"token: !custom synthetic", Malformed, false),
        (b"token: synthetic\n---\nname: test", Malformed, false),
        (b"token: x\n<<: {name: test}", Malformed, false),
        (b"token: x\nbroken: [", Malformed, false),
        (
            b"[[clients]]\naccess_token = 'SYNTHETIC-CANARY'",
            Toml,
            true,
        ),
        (b"service.nested = {password = 'placeholder'}", Toml, true),
        (b"[service]\nnote='token'\n", Toml, false),
        (b"[service]\ntoken=1\ntoken=2", Malformed, false),
        (b"; settings\n[service]\nTOKEN: SYNTHETIC-CANARY", Ini, true),
        (b"[service]\nendpoint=https://example.invalid\n", Ini, false),
        (
            b"[service]\nToken: synthetic\ntoken: synthetic",
            Malformed,
            false,
        ),
        (
            b"[service]\ntoken: synthetic\n[Service]\nname: test",
            Malformed,
            false,
        ),
        (b"[service]\ntoken=[broken", Malformed, false),
        (b"export TOKEN='synthetic'", AssignmentText, true),
        (b"api_key: synthetic", Yaml, true),
        (&[b'a'; MAX_INPUT + 1], Limit, false),
    ];
    let deep = format!("{}0{}", "[".repeat(17), "]".repeat(17));
    let wide = format!("[{}0]", "0,".repeat(256));
    let map = format!(
        "{{{}}}",
        (0..129)
            .map(|i| format!(r#""a{i}":0"#))
            .collect::<Vec<_>>()
            .join(",")
    );
    let key = format!(r#"{{"{}":1}}"#, "k".repeat(257));
    let deep_yaml = format!("example: {}0{}", "[".repeat(18), "]".repeat(18));
    let wide_yaml = format!("array: [{}0]", "0,".repeat(256));
    let deep_toml = format!("{}token = true", "key.".repeat(17));
    let wide_toml = format!("items = [{}0]", "0,".repeat(256));
    let guard = ds_isolation::OfflineGuard::enter()
        .unwrap()
        .restrict_to_memory()
        .unwrap();
    for data in [
        deep, wide, map, key, deep_yaml, wide_yaml, deep_toml, wide_toml,
    ] {
        assert_eq!(classify(&guard, data.as_bytes()).format, Malformed);
    }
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
