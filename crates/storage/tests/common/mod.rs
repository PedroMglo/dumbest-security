use std::{
    fs,
    net::Ipv4Addr,
    os::unix::{fs::DirBuilderExt, net::UnixListener},
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

static CLUSTER_NUMBER: AtomicUsize = AtomicUsize::new(0);
const SYNTHETIC_PORT: &str = "55436";

pub struct Cluster {
    pub root: PathBuf,
    bin: PathBuf,
    running: bool,
}
impl Cluster {
    pub fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(self.bin.join(program));
        cmd.env_clear()
            .env("LC_ALL", "C")
            .env("HOME", &self.root)
            .env("PGDATA", self.root.join("data"))
            .env("PGHOST", &self.root)
            .env("PGPORT", SYNTHETIC_PORT)
            .env("PGDATABASE", "postgres")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        cmd
    }
    pub fn create() -> Self {
        let mut cluster = Self::init();
        cluster.start_on(None);
        cluster
    }

    pub fn init() -> Self {
        let bin = PathBuf::from(
            std::env::var_os("DS_PG_BIN")
                .expect("set DS_PG_BIN to a trusted PostgreSQL 17 bin directory"),
        );
        assert!(bin.is_absolute());
        let sequence = CLUSTER_NUMBER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::current_dir().unwrap().join(format!(
            ".ds-synthetic-pg-{}-{sequence}",
            std::process::id()
        ));
        // The socket path is included in pg_ctl server options.
        assert!(root
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(c)));
        assert!(root.as_os_str().len() < 90);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let cluster = Self {
            root,
            bin,
            running: false,
        };
        // Check the server's own local endpoint before allocating its database.
        // The socket lives inside the private fixture directory and is removed before initdb.
        let endpoint = cluster.root.join(format!(".s.PGSQL.{SYNTHETIC_PORT}"));
        let probe = UnixListener::bind(&endpoint).unwrap_or_else(|error| {
            panic!(
                "synthetic PostgreSQL cannot bind its private Unix socket before initdb ({:?}, errno {:?})",
                error.kind(),
                error.raw_os_error(),
            )
        });
        drop(probe);
        fs::remove_file(endpoint).expect("remove the synthetic PostgreSQL socket probe");
        assert!(cluster
            .command("initdb")
            .args([
                "--auth-local=peer",
                "--auth-host=reject",
                "--no-locale",
                "-E",
                "UTF8"
            ])
            .output()
            .unwrap()
            .status
            .success());
        cluster
    }

    pub fn start_on(&mut self, address: Option<Ipv4Addr>) {
        assert!(!self.running);
        // pg_ctl interprets server options through a shell. The socket directory
        // is restricted above to common path characters and numeric suffixes.
        let listen = address.map_or_else(|| "''".to_owned(), |ip| ip.to_string());
        let opts = format!(
            "-c listen_addresses={listen} -k {} -p {SYNTHETIC_PORT} -c unix_socket_permissions=0700",
            self.root.display()
        );
        self.running = true;
        let result = self
            .command("pg_ctl")
            .args(["-l", "server.log", "-o", &opts, "-w", "start"])
            .output()
            .expect("start the disposable PostgreSQL cluster");
        assert!(
            result.status.success(),
            "synthetic PostgreSQL failed after the Unix socket probe ({})",
            result.status,
        );
    }
    pub fn sql(&self, statement: &str) -> bool {
        self.command("psql")
            .args(["-X", "-w", "-v", "ON_ERROR_STOP=1", "-c", statement])
            .output()
            .unwrap()
            .status
            .success()
    }
    pub fn setup_role(&self) {
        use std::io::Write;
        let output = self
            .command("psql")
            .args(["-X", "-A", "-t", "-w", "-c", "SELECT current_user"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let user = String::from_utf8(output.stdout).unwrap();
        let user = user.trim();
        assert!(
            !user.is_empty()
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        );
        // Only this disposable, dedicated synthetic database is affected.
        assert!(self.sql("REVOKE TEMPORARY ON DATABASE postgres FROM PUBLIC"));
        assert!(self.sql("CREATE ROLE ds_coverage LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"));
        let data = self.root.join("data");
        let mut ident = fs::OpenOptions::new()
            .append(true)
            .open(data.join("pg_ident.conf"))
            .unwrap();
        writeln!(ident, "ds_synthetic {user} ds_coverage").unwrap();
        let hba = data.join("pg_hba.conf");
        let old = fs::read_to_string(&hba).unwrap();
        fs::write(
            &hba,
            format!("local postgres ds_coverage peer map=ds_synthetic\n{old}"),
        )
        .unwrap();
        assert!(self.sql("SELECT pg_reload_conf()"));
        for _ in 0..50 {
            if self
                .command("psql")
                .args(["-X", "-w", "-U", "ds_coverage", "-c", "SELECT 1"])
                .output()
                .unwrap()
                .status
                .success()
            {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("synthetic peer authentication unavailable");
    }
    pub fn stop(&mut self) -> bool {
        if self.running {
            let stopped = self
                .command("pg_ctl")
                .args(["-m", "fast", "-w", "stop"])
                .output()
                .is_ok_and(|r| r.status.success());
            if !stopped {
                return false;
            }
            self.running = false;
        }
        true
    }
}
impl Drop for Cluster {
    fn drop(&mut self) {
        if self.stop() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}
