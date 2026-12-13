use ds_domain::{
    coverage::{CoverageReader, Summary},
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
      AND current_user='ds_coverage'
      AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
      AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
      AND NOT has_schema_privilege('ds_private', 'CREATE')
      AND NOT has_table_privilege('ds_private.coverage_v1',
                                 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
      AND has_table_privilege('ds_private.coverage_v1','INSERT')
      AND has_table_privilege('ds_private.coverage_v1','SELECT')
    FROM pg_roles WHERE rolname=current_user";
const INSERT: &str = "INSERT INTO ds_private.coverage_v1(run_id,summary)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ: &str = "SELECT summary FROM ds_private.coverage_v1 WHERE run_id=$1";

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

impl Broker {
    fn connect(rt: Runtime, stream: tokio::net::UnixStream, database: &str) -> Option<Self> {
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
            let row = client.query_one(PREFLIGHT, &[]).await.ok()?;
            row.try_get::<_, bool>(0).ok()?.then_some(client)
        })?;
        Some(Self { rt, client })
    }
    fn put(&mut self, run: &RunId, summary: &Summary) -> Option<()> {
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
    let put = match args.next()?.to_str()? {
        "put" => true,
        "get" => false,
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
    // Reset inherited signal disposition and mask. Enforce limits before
    // opening the stream, even if a parent ignored or blocked SIGALRM.
    // SAFETY: single-threaded, initialized sigset and scalar resource limits.
    unsafe {
        let mut signals = std::mem::zeroed();
        if libc::sigemptyset(&mut signals) != 0
            || libc::sigaddset(&mut signals, libc::SIGALRM) != 0
            || libc::signal(libc::SIGALRM, libc::SIG_DFL) == libc::SIG_ERR
            || libc::sigprocmask(libc::SIG_UNBLOCK, &signals, std::ptr::null_mut()) != 0
        {
            return None;
        }
        libc::alarm(15);
        let mut limit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_AS, &mut limit) != 0 {
            return None;
        }
        limit.rlim_cur = limit.rlim_cur.min(256 * 1024 * 1024);
        limit.rlim_max = limit.rlim_cur;
        if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0 {
            return None;
        }
    }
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
    let record = if put {
        let mut bytes = Vec::new();
        io::stdin().lock().take(4097).read_to_end(&mut bytes).ok()?;
        Some(Summary::decode(&bytes)?)
    } else {
        None
    };
    let mut db = Broker::connect(rt, socket, &database)?;
    if let Some(summary) = record {
        db.put(&run, &summary)?;
        Some(serde_json::json!({"stored":true}))
    } else {
        serde_json::to_value(db.coverage(&run).ok()??).ok()
    }
}
