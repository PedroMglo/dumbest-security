//! Opt-in SQL conformance test only. Creates its own cluster and accepts
//! no connection string, external dataset or pre-existing database.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

struct Cluster {
    root: PathBuf,
    bin: PathBuf,
    running: bool,
}
impl Cluster {
    fn command(&self, program: &str) -> Command {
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
    fn create() -> Self {
        let bin = PathBuf::from(
            std::env::var_os("DS_PG_BIN")
                .expect("set DS_PG_BIN to a trusted PostgreSQL 17 bin directory"),
        );
        assert!(bin.is_absolute());
        let root = Path::new("/tmp").join(format!("ds-synthetic-pg-{}", std::process::id()));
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
    fn sql(&self, statement: &str) -> bool {
        self.command("psql")
            .args(["-X", "-w", "-v", "ON_ERROR_STOP=1", "-c", statement])
            .output()
            .unwrap()
            .status
            .success()
    }
    fn stop(&mut self) -> bool {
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

#[test]
fn isolated_socket_migrations_constraints_and_rollback() {
    let mut pg = Cluster::create();
    assert!(pg.sql("DO $$ BEGIN IF current_setting('listen_addresses') <> '' OR inet_server_addr() IS NOT NULL THEN RAISE EXCEPTION 'expected private Unix socket'; END IF; END $$"));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0001_inventory.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0002_graph_snapshots.sql"
    )));
    assert!(pg.sql("INSERT INTO scan_runs VALUES ('s1',1,true,1,0,1);
        INSERT INTO occurrences VALUES ('s1',0,'configuration_candidate','dotenv',1,'filename_only')"));
    assert!(!pg.sql("INSERT INTO occurrences VALUES ('missing',1,'configuration_candidate','dotenv',0,'filename_only')"));
    assert!(!pg.sql("INSERT INTO occurrences VALUES ('s1',0,'configuration_candidate','dotenv',0,'filename_only')"));
    assert!(!pg.sql("INSERT INTO scan_runs VALUES ('s2',1,true,2,0,1)"));
    assert!(!pg.sql(
        "INSERT INTO graph_snapshots VALUES ('s1','domain.synthetic','synthetic',1,''::bytea)"
    ));
    assert!(pg.sql("BEGIN; DELETE FROM scan_runs;
        DO $$ BEGIN IF EXISTS (SELECT FROM occurrences) THEN RAISE EXCEPTION 'cascade'; END IF; END $$;
        ROLLBACK; DO $$ BEGIN IF (SELECT count(*) FROM occurrences) <> 1 THEN RAISE EXCEPTION 'rollback'; END IF; END $$"));
    assert!(pg.stop());
}
