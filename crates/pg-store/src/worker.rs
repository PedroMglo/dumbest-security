use ds_domain::{
    coverage::{CoverageReader, Summary},
    snapshot::{Snapshot, SnapshotReader, MAX_BYTES},
    RunId,
};
use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::net::UnixStream},
    path::PathBuf,
};
use tokio::runtime::Runtime;
use tokio_postgres::{config::SslMode, Client, Config, NoTls};

const PREFLIGHT: &str = "
    SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
      AND current_user='ds_coverage' AND current_user=session_user
      AND current_database()::text=$1 AND current_setting('search_path')='pg_catalog'
      AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
      AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
      AND NOT has_database_privilege(current_database(),'CREATE,TEMPORARY')
      AND has_schema_privilege('ds_private','USAGE')
      AND NOT has_schema_privilege('ds_private','CREATE,USAGE WITH GRANT OPTION')
    FROM pg_roles WHERE rolname=current_user";

// Qualified object names are fixed by the broker. Privileges on columns
// and delegation rights require their own checks. A view or trigger is
// outside the typed persistence contract, even with matching grants.
const TABLE_PERMISSIONS: &str = "
    SELECT c.relkind='r' AND c.relpersistence='p'
      AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
      AND NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
      AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)
      AND has_table_privilege(c.oid,'SELECT')
      AND has_table_privilege(c.oid,'INSERT')
      AND NOT has_table_privilege(c.oid,
          'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
      AND NOT has_any_column_privilege(c.oid,
          'UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
      AND (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)=2
      AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname='run_id'
          AND a.atttypid='int8'::regtype AND a.attnotnull AND NOT a.attisdropped)
      AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attname::text=$2
          AND a.atttypid='bytea'::regtype AND a.attnotnull AND NOT a.attisdropped)
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='ds_private' AND c.relname::text=$1";
const INSERT: &str = "INSERT INTO ds_private.coverage_v1(run_id,summary)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ: &str = "SELECT summary FROM ds_private.coverage_v1 WHERE run_id=$1";

const INSERT_SCAN: &str = "INSERT INTO ds_private.scan_v1(run_id,projection)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ_SCAN: &str = "SELECT s.projection,c.summary FROM ds_private.scan_v1 s
    JOIN ds_private.coverage_v1 c USING(run_id) WHERE s.run_id=$1";

struct Broker {
    rt: Runtime,
    client: Client,
}

fn number(id: &RunId) -> Option<i64> {
    let n = id.as_str().parse::<u32>().ok()?;
    (n > 0 && n.to_string() == id.as_str()).then_some(i64::from(n))
}

impl CoverageReader for Broker {
    type Error = ();
    fn coverage(&mut self, run: &RunId) -> Result<Option<Summary>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.client.query_opt(READ, &[&id]))
            .map_err(|_| ())?;
        row.map(|r| Summary::decode(r.try_get::<_, &[u8]>(0).map_err(|_| ())?).ok_or(()))
            .transpose()
    }
}

impl SnapshotReader for Broker {
    type Error = ();
    fn read_snapshot(&mut self, run: &RunId) -> Result<Option<Snapshot>, ()> {
        let id = number(run).ok_or(())?;
        let row = self
            .rt
            .block_on(self.client.query_opt(READ_SCAN, &[&id]))
            .map_err(|_| ())?;
        row.map(|r| {
            let scan = Snapshot::decode(r.try_get::<_, &[u8]>(0).map_err(|_| ())?).ok_or(())?;
            let summary = Summary::decode(r.try_get::<_, &[u8]>(1).map_err(|_| ())?).ok_or(())?;
            if scan.summary() != &summary {
                return Err(());
            }
            Ok(scan)
        })
        .transpose()
    }
}
impl Broker {
    fn connect(
        rt: Runtime,
        stream: tokio::net::UnixStream,
        database: &str,
        scan: bool,
    ) -> Option<Self> {
        let mut config = Config::new();
        config
            .user("ds_coverage")
            .dbname(database)
            .ssl_mode(SslMode::Disable)
            .options("-c search_path=pg_catalog -c statement_timeout=3000 -c lock_timeout=1500");
        let client = rt.block_on(async {
            let (client, connection) = config.connect_raw(stream, NoTls).await.ok()?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let row = client.query_one(PREFLIGHT, &[&database]).await.ok()?;
            if !row.try_get::<_, bool>(0).ok()? {
                return None;
            }
            for (table, payload) in [("coverage_v1", "summary"), ("scan_v1", "projection")] {
                if !scan && table == "scan_v1" {
                    continue;
                }
                let row = client
                    .query_one(TABLE_PERMISSIONS, &[&table, &payload])
                    .await
                    .ok()?;
                if !row.try_get::<_, bool>(0).ok()? {
                    return None;
                }
            }
            Some(client)
        })?;
        Some(Self { rt, client })
    }
    fn put(&mut self, run: &RunId, summary: &Summary, scan: Option<&Snapshot>) -> Option<()> {
        let n = number(run)?;
        // Project again into a fresh canonical record. Never send input bytes.
        let bytes = serde_json::to_vec(summary).ok()?;
        self.rt.block_on(async {
            let tx = self.client.transaction().await.ok()?;
            tx.execute(INSERT, &[&n, &bytes]).await.ok()?;
            let old = tx.query_one(READ, &[&n]).await.ok()?;
            if old.try_get::<_, &[u8]>(0).ok()? != bytes {
                return None;
            }
            if let Some(scan) = scan {
                if scan.summary() != summary {
                    return None;
                }
                let projection = serde_json::to_vec(scan).ok()?;
                tx.execute(INSERT_SCAN, &[&n, &projection]).await.ok()?;
                let row = tx.query_one(READ_SCAN, &[&n]).await.ok()?;
                if row.try_get::<_, &[u8]>(0).ok()? != projection
                    || row.try_get::<_, &[u8]>(1).ok()? != bytes
                {
                    return None;
                }
            }
            tx.commit().await.ok()
        })
    }
}

fn sealed() -> bool {
    // Probes never contact a destination. Require the second filter to deny
    // file access and new sockets before reading any application data.
    if std::fs::File::open(".")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(libc::EPERM)
    {
        return false;
    }
    for family in [libc::AF_INET, libc::AF_INET6, libc::AF_UNIX] {
        // SAFETY: socket creation takes three integer arguments.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM, 0) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            return false;
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
            return false;
        }
    }
    true
}

pub fn run() -> Option<serde_json::Value> {
    let mut args = std::env::args_os().skip(1);
    let (put, scan) = match args.next()?.to_str()? {
        "put" => (true, false),
        "get" => (false, false),
        "put-scan" => (true, true),
        "get-scan" => (false, true),
        _ => return None,
    };
    let dir = PathBuf::from(args.next()?);
    let port = args.next()?.to_str()?.parse::<u16>().ok()?;
    let database = args.next()?.into_string().ok()?;
    let run = RunId::parse(args.next()?.to_str()?)?;
    number(&run)?;
    if args.next().is_some()
        || database.is_empty()
        || database.len() > 63
        || !database
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
    {
        return None;
    }
    if put
        && !std::fs::read_link("/proc/self/fd/0")
            .ok()?
            .as_os_str()
            .as_encoded_bytes()
            .starts_with(b"pipe:[")
    {
        return None;
    }
    let pinned = ds_isolation::pin_postgres_endpoint(&dir, port).ok()?;
    let stream = UnixStream::connect(format!("/proc/self/fd/{}", pinned.as_raw_fd())).ok()?;
    drop(pinned);
    stream.set_nonblocking(true).ok()?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .ok()?;
    let socket = {
        let _entered = rt.enter();
        tokio::net::UnixStream::from_std(stream).ok()?
    };
    // SAFETY: geteuid has no arguments.
    if socket.peer_cred().ok()?.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    ds_isolation::seal_postgres_worker().ok()?;
    if !sealed() {
        return None;
    }
    let mut bytes = Vec::new();
    if put {
        let cap = if scan { MAX_BYTES } else { 4096 };
        io::stdin()
            .lock()
            .take((cap + 1) as u64)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > cap {
            return None;
        }
    }
    let record = if put && scan {
        Some(Snapshot::decode(&bytes)?)
    } else {
        None
    };
    let summary = if put && !scan {
        Some(Summary::decode(&bytes)?)
    } else {
        None
    };
    drop(bytes);
    let mut db = Broker::connect(rt, socket, &database, scan)?;
    if put {
        let counts = summary
            .as_ref()
            .or_else(|| record.as_ref().map(Snapshot::summary))?;
        db.put(&run, counts, record.as_ref())?;
        Some(serde_json::json!({"stored":true}))
    } else if scan {
        serde_json::to_value(db.read_snapshot(&run).ok()??).ok()
    } else {
        serde_json::to_value(db.coverage(&run).ok()??).ok()
    }
}
