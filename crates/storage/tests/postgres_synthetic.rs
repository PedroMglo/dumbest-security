//! Opt-in SQL conformance test only. Creates its own cluster and accepts
//! no connection string, external dataset or pre-existing database.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]

mod common;
use common::Cluster;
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
    assert!(pg.sql("INSERT INTO scan_runs VALUES ('s3',1,true,1,1,3)"));
    assert!(!pg.sql("INSERT INTO scan_runs VALUES ('future',1,true,1,1,4)"));
    assert!(!pg.sql(
        "INSERT INTO graph_snapshots VALUES ('s1','domain.synthetic','synthetic',1,''::bytea)"
    ));
    assert!(pg.sql("BEGIN; DELETE FROM scan_runs;
        DO $$ BEGIN IF EXISTS (SELECT FROM occurrences) THEN RAISE EXCEPTION 'cascade'; END IF; END $$;
        ROLLBACK; DO $$ BEGIN IF (SELECT count(*) FROM occurrences) <> 1 THEN RAISE EXCEPTION 'rollback'; END IF; END $$"));
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.stop());
}
