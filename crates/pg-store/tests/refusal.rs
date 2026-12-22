#![forbid(unsafe_code)]
use std::process::Command;

#[test]
fn no_uri_address_or_ambient_configuration() {
    for dir in [
        "192.0.2.1",
        "127.0.0.1",
        "[::1]",
        "db.invalid",
        "postgres://db.invalid",
        "./relative",
        "/proc",
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"))
            .env_clear()
            .env("PGHOST", "db.invalid")
            .args(["get", dir, "55436", "postgres", "1"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert_eq!(out.stderr, b"{\"error\":\"storage_refused\"}\n");
    }
}

#[cfg(not(feature = "private-tcp-preview"))]
#[test]
fn private_tcp_requires_a_preview_build() {
    let out = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"))
        .env_clear()
        .args([
            "private-tcp",
            "get",
            "127.0.0.1",
            "127.0.0.1",
            "55436",
            "lo",
            "pg.synthetic.invalid",
            "postgres",
            "1",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"storage_refused\"}\n");
}
