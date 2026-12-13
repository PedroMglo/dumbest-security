use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Stdio},
};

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
            .env("PGPORT", "55436")
            .env("PGDATABASE", "postgres")
            .current_dir(&self.root)
            .stdin(Stdio::null());
        cmd
    }
    pub fn create() -> Self {
        let bin = PathBuf::from(
            std::env::var_os("DS_PG_BIN")
                .expect("set DS_PG_BIN to a trusted PostgreSQL 17 bin directory"),
        );
        assert!(bin.is_absolute());
        let root = std::env::current_dir()
            .unwrap()
            .join(format!(".ds-synthetic-pg-{}", std::process::id()));
        // The socket path is included in pg_ctl server options.
        assert!(root
            .as_os_str()
            .as_encoded_bytes()
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"/_.-".contains(c)));
        assert!(root.as_os_str().len() < 90);
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut cluster = Self {
            root,
            bin,
            running: false,
        };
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
        // pg_ctl interprets server options through a shell. The socket directory
        // consists solely of a literal prefix and this process's numeric PID.
        let opts = format!(
            "-c listen_addresses='' -k {} -p 55436 -c unix_socket_permissions=0700",
            cluster.root.display()
        );
        cluster.running = true;
        assert!(cluster
            .command("pg_ctl")
            .args(["-l", "server.log", "-o", &opts, "-w", "start"])
            .output()
            .unwrap()
            .status
            .success());
        cluster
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
