use crate::{cluster::Cluster, coverage_rows, database_policy, loopback};
use data_encoding::BASE64;
use ds_domain::{coverage::Summary, ScanReport};
use ds_isolation::postgres_connect::{PrivateEndpoint, PrivateTcpConnection};
use ds_pg_store::private_tls::PrivateTls;
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use std::{
    env, fs,
    io::{Read, Write},
    net::Ipv4Addr,
    num::NonZeroU16,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    process::{self, Command, Output, Stdio},
};
use zeroize::Zeroizing;

mod broker_preview;
mod credential_files;
#[path = "../common/openpgp_pair_source.rs"]
mod openpgp_pair_source;
#[allow(dead_code)] // Only the portable comparison fixture is needed over private TLS.
#[path = "../../../storage/tests/common/openpgp_workload_archive.rs"]
mod openpgp_workload_archive;
mod private_link;
#[path = "../common/reuse_review.rs"]
mod reuse_review;
#[allow(dead_code)] // Only the portable fixtures are shared with the TLS supervisor.
#[path = "../../../storage/tests/common/reuse_review_archive.rs"]
mod reuse_review_archive;
#[path = "../common/ssh_pair_source.rs"]
mod ssh_pair_source;
mod tun;

const NAME: &str = "pg-live.synthetic.invalid";
const PASSWORD: &[u8] = b"synthetic-private-tcp-password";
const DATABASE: &str = "postgres";
const PORT: u16 = 55436;
const MAX_CA: usize = 16 * 1024;
const MAX_PASSWORD: usize = 1024;
const MAX_SUMMARY: usize = 4096;
const MAX_INPUT: usize = 6 + MAX_CA + MAX_PASSWORD + MAX_SUMMARY;

#[derive(Clone, Copy)]
enum Target {
    Loopback,
    Lan,
    Overlay,
}

impl Target {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "loopback" => Some(Self::Loopback),
            "lan" => Some(Self::Lan),
            "overlay" => Some(Self::Overlay),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Lan => "lan",
            Self::Overlay => "overlay",
        }
    }

    fn addresses(self) -> (Ipv4Addr, Ipv4Addr) {
        match self {
            Self::Loopback => (Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST),
            Self::Lan => (Ipv4Addr::new(10, 151, 2, 1), Ipv4Addr::new(10, 151, 2, 2)),
            Self::Overlay => (Ipv4Addr::new(100, 98, 2, 1), Ipv4Addr::new(100, 98, 2, 2)),
        }
    }

    fn prepare(self) -> Result<PrivateTcpConnection, &'static str> {
        let port = NonZeroU16::new(PORT).unwrap();
        let prepared = match self {
            Self::Loopback => PrivateTcpConnection::prepare_reactor(port),
            Self::Lan | Self::Overlay => {
                let (source, peer) = self.addresses();
                let endpoint = PrivateEndpoint::new(source, peer, port, private_link::CLIENT_IF)
                    .ok_or("guard_refused")?;
                PrivateTcpConnection::prepare_private_reactor(&endpoint)
            }
        };
        prepared.map_err(|_| "guard_refused")
    }
}

pub fn main() {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--tls-supervisor") => {
            let id = args.next().unwrap().parse().unwrap();
            let target = Target::parse(&args.next().unwrap()).unwrap();
            assert!(args.next().is_none());
            let network = loopback::Loopback::bring_up(id);
            match target {
                Target::Loopback => supervise(target),
                Target::Lan | Target::Overlay => private_link::supervise(&network, target),
            }
            println!("isolated PostgreSQL TLS ({}): typed coverage round-trip, refusals and closed connection gate", target.name());
        }
        Some("--tls-server") => {
            let id = args.next().unwrap().parse().unwrap();
            let target = Target::parse(&args.next().unwrap()).unwrap();
            let wire = args.next().map(|value| value.parse().unwrap());
            assert!(args.next().is_none());
            private_link::serve(id, target, wire);
        }
        Some("--tls-worker") => {
            std::panic::set_hook(Box::new(|_| {}));
            let result = (|| {
                let target = args
                    .next()
                    .and_then(|value| Target::parse(&value))
                    .ok_or("arguments")?;
                let identity = args.next().ok_or("arguments")?;
                let operation = args.next().ok_or("arguments")?;
                let id = args
                    .next()
                    .ok_or("arguments")?
                    .parse::<u32>()
                    .map_err(|_| "arguments")?;
                if id == 0 || args.next().is_some() {
                    return Err("arguments");
                }
                worker(target, &identity, &operation, i64::from(id))
            })();
            if let Err(stage) = result {
                eprintln!("{stage}");
                process::exit(1);
            }
        }
        None => {
            if env::var("DS_PG_TCP_NAMESPACE_TEST").as_deref() == Ok("1") {
                run(Target::Loopback);
            }
            if env::var("DS_PG_PRIVATE_ROUTE_TEST").as_deref() == Ok("1") {
                crate::veth::require_driver();
                tun::require_driver();
                run(Target::Lan);
                run(Target::Overlay);
            }
        }
        Some(_) => panic!("unknown synthetic TLS command"),
    }
}

fn run(target: Target) {
    let bin = env::var_os("DS_PG_BIN").expect("set DS_PG_BIN to the verified PostgreSQL tools");
    let mut command = loopback::supervisor_command("--tls-supervisor");
    command.arg(target.name()).env("DS_PG_BIN", bin);
    let scanner = env::var_os("DS_PG_SCAN_BIN");
    let checks_config = scanner.is_some() && matches!(target, Target::Loopback);
    let capture = scanner
        .as_ref()
        .filter(|_| matches!(target, Target::Overlay))
        .map(|binary| credential_files::prepare_capture_impact(Path::new(binary)));
    let continuity = scanner
        .as_ref()
        .map(|binary| credential_files::history_continuity::prepare(Path::new(binary)));
    if let Some(scan) = scanner {
        command.env("DS_PG_SCAN_BIN", scan);
    }
    if let Some(fixture) = &capture {
        command.env("DS_PG_OCCURRENCE_FIXTURE", &fixture.0);
    }
    if let Some(fixture) = &continuity {
        command.env("DS_PG_CONTINUITY_FIXTURE", &fixture.0);
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config_evidence = if checks_config {
        "PostgreSQL TLS file lineage matched the running server's certificate, private key and client CA settings\n"
    } else {
        ""
    };
    let expected = format!("{config_evidence}isolated PostgreSQL TLS ({}): typed coverage round-trip, refusals and closed connection gate\n", target.name());
    assert_eq!(out.stdout, expected.as_bytes());
    print!("{expected}");
}

fn write_pem(path: &Path, label: &str, der: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    writeln!(file, "-----BEGIN {label}-----").unwrap();
    for row in BASE64.encode(der).as_bytes().chunks(64) {
        file.write_all(row).unwrap();
        file.write_all(b"\n").unwrap();
    }
    writeln!(file, "-----END {label}-----").unwrap();
}

fn provision_tls(cluster: &Cluster, source: Ipv4Addr) -> Vec<u8> {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    let root_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&root_key).unwrap().der().to_vec();
    let issuer = Issuer::new(params, root_key);
    let mut params = CertificateParams::new(vec![NAME.to_owned()]).unwrap();
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server_key = KeyPair::generate().unwrap();
    let signed = params.signed_by(&server_key, &issuer).unwrap();
    let data = cluster.root.join("data");
    write_pem(&data.join("server.crt"), "CERTIFICATE", signed.der());
    write_pem(
        &data.join("server.key"),
        "PRIVATE KEY",
        server_key.serialized_der(),
    );
    write_pem(&data.join("client-ca.crt"), "CERTIFICATE", &ca);
    let hba = data.join("pg_hba.conf");
    let previous = fs::read_to_string(&hba).unwrap();
    fs::write(
        &hba,
        format!("hostssl postgres ds_coverage {source}/32 scram-sha-256\n{previous}"),
    )
    .unwrap();
    let mut config = fs::OpenOptions::new()
        .append(true)
        .open(data.join("postgresql.conf"))
        .unwrap();
    writeln!(
        config,
        "\nssl = on\nssl_cert_file 'server.crt'\nssl_key_file = 'server.key'\n\
         ssl_ca_file = 'client-ca.crt'\npassword_encryption = 'scram-sha-256'"
    )
    .unwrap();
    ca
}

fn launch(
    target: Target,
    identity: &str,
    operation: &str,
    id: u32,
    ca: &[u8],
    password: &[u8],
    body: &[u8],
) -> Output {
    let mut child = Command::new(env::current_exe().unwrap())
        .env_clear()
        .args([
            "--tls-worker",
            target.name(),
            identity,
            operation,
            &id.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut writer = child.stdin.take().unwrap();
        writer
            .write_all(&u32::try_from(ca.len()).unwrap().to_be_bytes())
            .unwrap();
        writer
            .write_all(&u16::try_from(password.len()).unwrap().to_be_bytes())
            .unwrap();
        writer.write_all(ca).unwrap();
        writer.write_all(password).unwrap();
        writer.write_all(body).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn expect_success(out: Output) -> Vec<u8> {
    assert!(
        out.status.success() && out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn expect_refused(out: Output, stage: &str) {
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, format!("{stage}\n").as_bytes());
}

fn provision_database(target: Target) -> (Cluster, Vec<u8>) {
    let (source, address) = target.addresses();
    let mut pg = Cluster::init();
    let ca = provision_tls(&pg, source);
    pg.start_on(Some(address));
    pg.setup_role();
    let password = std::str::from_utf8(PASSWORD).unwrap();
    assert!(password
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    assert!(pg.sql(&format!("ALTER ROLE ds_coverage PASSWORD '{password}'")));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0004_scan.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0005_lineage.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0006_formats.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0007_credential_reuse.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0008_openpgp.sql"
    )));
    assert!(pg.sql(include_str!("../../../../migrations/postgres/0009_ssh.sql")));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0011_keepass.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0010_x509.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0015_format_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0016_identity_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0017_identity_journal.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0018_workload_receipts.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0019_identity_format_evidence.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0020_x509_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0021_format_lineage.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0022_systemd_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0023_compose_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0024_occurrence_formats.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0025_credential_reuse_review.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0026_x509_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0027_occurrence_eligibility.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0028_openpgp_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0029_openpgp_workload_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0030_ssh_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0031_move_review_archive.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0032_format_lineage_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0033_capture_impact_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0034_keepass_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0036_pip_tls_workload_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0037_java_tls_workload_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0038_ssh_pair_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0039_capture_lineage_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0041_openpgp_pair_source.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0042_gnupg_keyring_comparison.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../../migrations/postgres/0048_workload_object_source.sql"
    )));
    (pg, ca)
}

fn supervise(target: Target) {
    let (mut pg, ca) = provision_database(target);
    if let Some(scanner) = env::var_os("DS_PG_SCAN_BIN") {
        check_tls_config(&pg, Path::new(&scanner));
        println!("PostgreSQL TLS file lineage matched the running server's certificate, private key and client CA settings");
    }
    round_trip(target, &ca, |step| administer(&pg, step));
    assert!(pg.stop());
}

fn check_tls_config(pg: &Cluster, scanner: &Path) {
    use ds_domain::formats::lineage::{
        postgres_tls_files::{DeclaredTls, Role},
        FileReference, FormatLineage,
    };

    let active = expect_success(
        pg.command("psql")
            .args([
                "-XAtw",
                "-c",
                "SELECT current_setting('ssl'), current_setting('ssl_cert_file'), \
                 current_setting('ssl_key_file'), current_setting('ssl_ca_file')",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(active, b"on|server.crt|server.key|client-ca.crt\n");

    let data = pg.root.join("data");
    let projection = expect_success(
        Command::new(scanner)
            .env_clear()
            .args([
                "synthetic-postgres-tls-lineage",
                "2099-03-01T00:00:00Z",
                "--base",
            ])
            .arg(&data)
            .arg(data.join("postgresql.conf"))
            .arg("--")
            .arg(data.join("server.crt"))
            .arg(data.join("server.key"))
            .arg(data.join("client-ca.crt"))
            .output()
            .unwrap(),
    );
    let lineage = FormatLineage::decode(&projection).unwrap();
    let report = lineage.postgres_tls_files().unwrap();
    assert_eq!(report.tls, DeclaredTls::Enabled);
    assert!(!report.has_includes);
    assert_eq!(lineage.reference_count(), 3);
    assert_eq!(
        report
            .settings
            .iter()
            .map(|setting| (setting.role, setting.file))
            .collect::<Vec<_>>(),
        [
            (Role::Certificate, FileReference::Selected { occurrence: 1 }),
            (Role::PrivateKey, FileReference::Selected { occurrence: 2 }),
            (Role::ClientCa, FileReference::Selected { occurrence: 3 }),
        ]
    );
    for private in [
        "postgresql.conf",
        "server.crt",
        "server.key",
        "client-ca.crt",
        "BEGIN PRIVATE KEY",
    ] {
        assert!(!String::from_utf8_lossy(&projection).contains(private));
    }
}

fn round_trip(target: Target, ca: &[u8], mut administer: impl FnMut(&str)) {
    let report = |visited| {
        serde_json::to_vec(
            &Summary::from_scan(&ScanReport {
                visited,
                ..ScanReport::default()
            })
            .unwrap(),
        )
        .unwrap()
    };
    let expected = report(1);
    for _ in 0..2 {
        assert_eq!(
            expect_success(launch(target, NAME, "put", 1, ca, PASSWORD, &expected)),
            expected
        );
    }
    expect_refused(
        launch(target, NAME, "put", 1, ca, PASSWORD, &report(2)),
        "coverage_refused",
    );
    expect_refused(
        launch(
            target,
            "wrong.synthetic.invalid",
            "put",
            2,
            ca,
            PASSWORD,
            &report(2),
        ),
        "tls_refused",
    );
    expect_refused(
        launch(
            target,
            NAME,
            "put",
            3,
            ca,
            b"synthetic-wrong-password",
            &report(3),
        ),
        "tls_refused",
    );
    let mismatched_ca = {
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.self_signed(&KeyPair::generate().unwrap()).unwrap()
    };
    expect_refused(
        launch(
            target,
            NAME,
            "put",
            4,
            mismatched_ca.der(),
            PASSWORD,
            &report(4),
        ),
        "tls_refused",
    );
    expect_refused(
        launch(
            target,
            NAME,
            "put",
            5,
            ca,
            PASSWORD,
            br#"{"raw":"synthetic-canary"}"#,
        ),
        "input_refused",
    );
    assert_eq!(
        expect_success(launch(target, NAME, "get", 1, ca, PASSWORD, b"")),
        expected
    );
    for (add, remove, refusal) in [
        ("grant temporary", "revoke temporary", "session_refused"),
        ("grant update", "revoke update", "coverage_refused"),
        ("add default", "drop default", "coverage_refused"),
    ] {
        administer(add);
        expect_refused(launch(target, NAME, "get", 1, ca, PASSWORD, b""), refusal);
        administer(remove);
        assert_eq!(
            expect_success(launch(target, NAME, "get", 1, ca, PASSWORD, b"")),
            expected
        );
    }
    administer("corrupt row");
    expect_refused(
        launch(target, NAME, "get", 99, ca, PASSWORD, b""),
        "coverage_refused",
    );
    broker_preview::exercise(target, ca, &expected, &mut administer);
    credential_files::exercise(target, ca, &expected);
    broker_preview::exercise_reuse_review(target, ca);
    if matches!(target, Target::Overlay) {
        broker_preview::exercise_keepass_review(target, ca);
        broker_preview::exercise_ssh_pair_source(target, ca);
        broker_preview::exercise_openpgp_pair_source(target, ca);
        broker_preview::exercise_apache_auth_review(target, ca);
    }
    broker_preview::exercise_java_tls_replay(target, ca);
    credential_files::exercise_continuity(target, ca, &mut administer);
}

fn administer(pg: &Cluster, step: &str) {
    let sql = match step {
        "grant temporary" => "GRANT TEMPORARY ON DATABASE postgres TO ds_coverage",
        "revoke temporary" => "REVOKE TEMPORARY ON DATABASE postgres FROM ds_coverage",
        "grant update" => "GRANT UPDATE (summary) ON ds_private.coverage_v1 TO ds_coverage",
        "revoke update" => "REVOKE UPDATE (summary) ON ds_private.coverage_v1 FROM ds_coverage",
        "set repeatable read" => {
            "ALTER ROLE ds_coverage SET default_transaction_isolation='repeatable read'"
        }
        "reset isolation" => "ALTER ROLE ds_coverage RESET default_transaction_isolation",
        "drop lineage constraint" => "ALTER TABLE ds_private.lineage_v1 DROP CONSTRAINT lineage_v1_run_id_fkey",
        "restore lineage constraint" => "ALTER TABLE ds_private.lineage_v1 ADD CONSTRAINT lineage_v1_run_id_fkey FOREIGN KEY (run_id) REFERENCES ds_private.scan_v1(run_id)",
        "add default" => {
            "ALTER TABLE ds_private.coverage_v1 ALTER COLUMN summary SET DEFAULT '\\x'::bytea"
        }
        "drop default" => "ALTER TABLE ds_private.coverage_v1 ALTER COLUMN summary DROP DEFAULT",
        "grant workload object update" => "GRANT UPDATE(same_location) ON ds_private.workload_object_source_v1 TO ds_coverage",
        "revoke workload object update" => "REVOKE UPDATE(same_location) ON ds_private.workload_object_source_v1 FROM ds_coverage",
        "corrupt row" => {
            assert!(pg.sql("DO $$ BEGIN IF (SELECT count(*) FROM ds_private.coverage_v1)<>1 THEN RAISE EXCEPTION 'count'; END IF; END $$"));
            "INSERT INTO ds_private.coverage_v1 VALUES (99, convert_to('synthetic-canary', 'UTF8'))"
        }
        _ => panic!("unknown synthetic database step"),
    };
    assert!(pg.sql(sql));
}

fn worker(target: Target, identity: &str, operation: &str, id: i64) -> Result<(), &'static str> {
    if !fs::read_link("/proc/self/fd/0")
        .map_err(|_| "input_refused")?
        .as_os_str()
        .as_encoded_bytes()
        .starts_with(b"pipe:[")
    {
        return Err("input_refused");
    }
    let tcp = target.prepare()?;
    let (descriptor, address, length) = tcp.probe_arguments();
    // SAFETY: this probes whether the first filter admits a duplicate of
    // the still-owned TCP descriptor during reactor bootstrap.
    check_refused(unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 3) })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|_| "reactor_refused")?;
    let mut input = Zeroizing::new(Vec::with_capacity(MAX_INPUT + 1));
    std::io::stdin()
        .lock()
        .take((MAX_INPUT + 1) as u64)
        .read_to_end(&mut input)
        .map_err(|_| "input_refused")?;
    let (ca, password, body) = parse_input(&input).ok_or("input_refused")?;
    let expected = match operation {
        "put" => Some(Summary::decode(body).ok_or("input_refused")?),
        "get" if body.is_empty() => None,
        _ => return Err("input_refused"),
    };
    let tls = PrivateTls::new(identity, ca).map_err(|_| "tls_refused")?;
    let stream = tcp.connect().map_err(|_| "connect_refused")?;
    assert_sealed(stream.as_raw_fd(), descriptor, address, length)?;
    let stream = {
        let _entered = runtime.enter();
        tokio::net::TcpStream::from_std(stream).map_err(|_| "stream_refused")?
    };
    let (mut client, connection) = runtime
        .block_on(tls.connect_on(stream, DATABASE, password))
        .map_err(|_| "tls_refused")?;
    drop(input);
    runtime.spawn(async move {
        let _ = connection.await;
    });
    let saved = runtime.block_on(async {
        let (source, peer) = target.addresses();
        database_policy::preflight(
            &client,
            DATABASE,
            Some((&source.to_string(), &peer.to_string())),
        )
        .await
        .ok_or("session_refused")?;
        let transaction = database_policy::begin(
            &mut client,
            database_policy::LOCK_COVERAGE,
            &[database_policy::COVERAGE],
            tokio_postgres::IsolationLevel::ReadCommitted,
        )
        .await
        .ok_or("coverage_refused")?;
        if let Some(expected) = &expected {
            coverage_rows::put(&transaction, id, expected)
                .await
                .ok_or("coverage_refused")?;
        }
        let saved = coverage_rows::read(&transaction, id)
            .await
            .map_err(|_| "coverage_refused")?
            .ok_or("coverage_refused")?;
        transaction.commit().await.map_err(|_| "coverage_refused")?;
        Ok::<_, &'static str>(saved)
    })?;
    print!(
        "{}",
        serde_json::to_string(&saved).map_err(|_| "output_refused")?
    );
    std::io::stdout().flush().map_err(|_| "output_refused")
}

fn parse_input(bytes: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    if bytes.len() > MAX_INPUT {
        return None;
    }
    let ca_len = u32::from_be_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    let password_len = usize::from(u16::from_be_bytes(bytes.get(4..6)?.try_into().ok()?));
    if !(1..=MAX_CA).contains(&ca_len) || !(1..=MAX_PASSWORD).contains(&password_len) {
        return None;
    }
    let (ca, tail) = bytes.get(6..)?.split_at_checked(ca_len)?;
    let (password, summary) = tail.split_at_checked(password_len)?;
    (summary.len() <= MAX_SUMMARY).then_some((ca, password, summary))
}

fn assert_sealed(
    fd: i32,
    expected: i32,
    address: *const libc::sockaddr,
    length: libc::socklen_t,
) -> Result<(), &'static str> {
    if fd != expected {
        return Err("guard_refused");
    }
    // SAFETY: the tests use the still-owned stream and its sealed loopback address.
    unsafe {
        check_refused(libc::connect(fd, address, length))?;
        check_refused(libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0))?;
        check_refused(libc::epoll_create1(libc::EPOLL_CLOEXEC))?;
        check_refused(libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK))?;
        check_refused(libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3))?;
    }
    Ok(())
}

fn check_refused(value: i32) -> Result<(), &'static str> {
    let ok = value == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
    ok.then_some(()).ok_or("guard_refused")
}
