//! Transport, role and relation checks shared by the PostgreSQL workers.
use tokio_postgres::{Client, IsolationLevel, Transaction};

pub(crate) type Table = (
    &'static str,
    &'static str,
    Option<(&'static str, &'static str)>,
);
pub(crate) const COVERAGE: Table = ("coverage_v1", "summary", None);
pub(crate) const IDENTITY: Table = (
    "identity_event_v1",
    "",
    Some(("ds_private.identity_event_v1", "ds_private.scan_v1")),
);
pub(crate) const WORKLOAD_RECEIPT: Table = (
    "workload_receipt_v1",
    "sequence",
    Some(("ds_private.workload_receipt_v1", "ds_private.lineage_v1")),
);
pub(crate) const IDENTITY_FORMAT: Table = ("identity_format_evidence_v1", "", None);
pub(crate) const OCCURRENCE_FORMAT: Table = (
    "occurrence_format_v1",
    "",
    Some(("ds_private.occurrence_format_v1", "ds_private.scan_v1")),
);
pub(crate) const X509_SOURCE: Table = (
    "x509_source_v1",
    "scan_run_id",
    Some(("ds_private.x509_source_v1", "ds_private.x509_v1")),
);
pub(crate) const OPENPGP_SOURCE: Table = (
    "openpgp_source_v1",
    "scan_run_id",
    Some(("ds_private.openpgp_source_v1", "ds_private.openpgp_v1")),
);
pub(crate) const OPENPGP_PAIR_SOURCE: Table = (
    "openpgp_pair_source_v1",
    "",
    Some(("ds_private.openpgp_pair_source_v1", "ds_private.openpgp_v1")),
);
pub(crate) const SSH_SOURCE: Table = (
    "ssh_source_v1",
    "scan_run_id",
    Some(("ds_private.ssh_source_v1", "ds_private.ssh_v1")),
);
pub(crate) const SSH_PAIR_SOURCE: Table = (
    "ssh_pair_source_v1",
    "",
    Some(("ds_private.ssh_pair_source_v1", "ds_private.ssh_v1")),
);
pub(crate) const REUSE_SOURCE: Table = (
    "credential_reuse_source_v1",
    "",
    Some((
        "ds_private.credential_reuse_source_v1",
        "ds_private.credential_reuse_v1",
    )),
);
pub(crate) const WORKLOAD_OBJECT_SOURCE: Table = ("workload_object_source_v1", "", None);
pub(crate) const CAPTURE_LINEAGE_COMPARISON: Table = ("capture_lineage_comparison_v1", "", None);
pub(crate) const AWS_PROFILE_COMPARISON: Table = ("aws_profile_comparison_v1", "", None);
pub(crate) const CARGO_REGISTRY_COMPARISON: Table =
    ("cargo_registry_workload_comparison_v1", "", None);
pub(crate) const GNUPG_KEYRING_COMPARISON: Table = ("gnupg_keyring_comparison_v1", "", None);
pub(crate) const GNUPG_OWNERTRUST: Table = ("gnupg_ownertrust_v1", "", None);
pub(crate) const X509_REQUEST_COMPARISON: Table = ("x509_request_comparison_v1", "", None);
pub(crate) const BOUND_KUBERNETES: Table = ("bound_kubernetes_v1", "", None);
pub(crate) const BOUND_KUBERNETES_COMPARISON: Table = ("bound_kubernetes_comparison_v1", "", None);
pub(crate) const GNUPG_OWNERTRUST_COMPARISON: Table = ("gnupg_ownertrust_comparison_v1", "", None);
pub(crate) const KEEPASS_SOURCE: Table = (
    "keepass_source_v1",
    "scan_run_id",
    Some(("ds_private.keepass_source_v1", "ds_private.keepass_v1")),
);
pub(crate) const FORMAT_LINEAGE_SOURCE: Table = (
    "format_lineage_source_v1",
    "scan_run_id",
    Some((
        "ds_private.format_lineage_source_v1",
        "ds_private.format_lineage_v1",
    )),
);
pub(crate) const LOCK_COVERAGE: &str =
    "LOCK TABLE ONLY ds_private.coverage_v1 IN ROW EXCLUSIVE MODE";

macro_rules! preflight_query {
    ($transport:literal) => {
        concat!(
            "SELECT ",
            $transport,
            "
      AND current_user='ds_coverage' AND current_user=session_user
      AND current_database()::text=$1 AND current_setting('search_path')='pg_catalog'
      AND current_setting('session_replication_role')='origin'
      AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
      AND NOT EXISTS (SELECT 1 FROM pg_auth_members WHERE member=pg_roles.oid)
      AND NOT has_database_privilege(current_database(),'CREATE,TEMPORARY')
      AND has_schema_privilege('ds_private','USAGE')
      AND NOT has_schema_privilege('ds_private','CREATE,USAGE WITH GRANT OPTION')
    FROM pg_roles WHERE rolname=current_user"
        )
    };
}

const UNIX_PREFLIGHT: &str =
    preflight_query!("inet_server_addr() IS NULL AND current_setting('listen_addresses')=''");
const TLS_PREFLIGHT: &str = preflight_query!(
    "host(inet_client_addr())=$2::text AND host(inet_server_addr())=$3::text
      AND EXISTS (SELECT 1 FROM pg_stat_ssl WHERE pid=pg_backend_pid() AND ssl)"
);

// Qualified object names are fixed by the broker. Privileges on columns
// and delegation rights require their own checks. A view or trigger is
// outside the typed persistence contract, even with matching grants.
macro_rules! table_policy {
    ($columns:literal, $joins:literal) => {
        concat!("
    SELECT c.relkind='r' AND c.relpersistence='p'
      AND NOT (c.relrowsecurity OR c.relforcerowsecurity OR c.relispartition OR c.relhasrules)
      AND NOT EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid=c.oid AND NOT t.tgisinternal)
      AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhparent=c.oid OR i.inhrelid=c.oid)
      AND has_table_privilege(c.oid,'SELECT')
      AND has_table_privilege(c.oid,'INSERT')
      AND NOT has_table_privilege(c.oid,
          'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')
      AND NOT has_any_column_privilege(c.oid,
          'UPDATE,REFERENCES,SELECT WITH GRANT OPTION,INSERT WITH GRANT OPTION')",
      $columns,
      " FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace ",
      $joins,
      " WHERE n.nspname='ds_private' AND c.relname::text=$1")
    };
}

const TABLE_PERMISSIONS: &str = table_policy!(
    " AND (SELECT count(*) FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)=2
      AND key_column.atttypid='int8'::regtype AND key_column.attnotnull
      AND payload.atttypid=$3::text::regtype AND payload.attnotnull
      AND NOT (key_column.atthasdef OR payload.atthasdef
          OR key_column.attidentity<>'' OR payload.attidentity<>'')
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[key_column.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)
      AND (NOT $4 OR EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='u' AND k.conkey=ARRAY[payload.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisunique AND idx.indisvalid
            AND idx.indisready AND idx.indislive))",
    "JOIN pg_attribute key_column ON key_column.attrelid=c.oid AND key_column.attname='run_id'
        AND NOT key_column.attisdropped
    JOIN pg_attribute payload ON payload.attrelid=c.oid AND payload.attname::text=$2
        AND NOT payload.attisdropped"
);
const IDENTITY_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = ARRAY['asset','effective_ns','event_id','ordinal','prior','recorded_ns','run_id','sequence','version']
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>'int8'::regtype OR a.atthasdef OR a.attidentity<>''
              OR a.attnotnull<>(a.attname<>'prior')))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[event_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='u' AND k.conkey=ARRAY[sequence_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisunique AND idx.indisvalid
            AND idx.indisready AND idx.indislive)
      AND EXISTS (
          SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.confrelid=c.oid
            AND k.contype='f' AND k.convalidated AND NOT k.condeferrable
            AND k.confupdtype='a' AND k.confdeltype='a' AND k.confmatchtype='s'
            AND k.conkey=ARRAY[prior_key.attnum, run_key.attnum, ordinal_key.attnum]
            AND k.confkey=ARRAY[event_key.attnum, run_key.attnum, ordinal_key.attnum]
            AND (SELECT count(*) FROM pg_trigger t WHERE t.tgconstraint=k.oid
                 AND t.tgisinternal AND t.tgenabled IN ('O','A'))=4)",
    "JOIN pg_attribute event_key ON event_key.attrelid=c.oid AND event_key.attname='event_id'
        AND NOT event_key.attisdropped
     JOIN pg_attribute sequence_key ON sequence_key.attrelid=c.oid AND sequence_key.attname='sequence'
        AND NOT sequence_key.attisdropped
     JOIN pg_attribute prior_key ON prior_key.attrelid=c.oid AND prior_key.attname='prior'
        AND NOT prior_key.attisdropped
     JOIN pg_attribute run_key ON run_key.attrelid=c.oid AND run_key.attname='run_id'
        AND NOT run_key.attisdropped
     JOIN pg_attribute ordinal_key ON ordinal_key.attrelid=c.oid AND ordinal_key.attname='ordinal'
        AND NOT ordinal_key.attisdropped"
);
const FOREIGN_KEY: &str = "
    SELECT EXISTS (
        SELECT 1 FROM pg_constraint k
        JOIN pg_attribute s ON s.attrelid=k.conrelid AND s.attname::text=$3 AND NOT s.attisdropped
        JOIN pg_attribute c ON c.attrelid=k.confrelid AND c.attname='run_id' AND NOT c.attisdropped
        WHERE k.contype='f' AND k.conrelid=$1::text::regclass
            AND k.confrelid=$2::text::regclass
            AND k.conkey=ARRAY[s.attnum] AND k.confkey=ARRAY[c.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND k.confupdtype='a' AND k.confdeltype='a' AND k.confmatchtype='s'
            AND (SELECT count(*) FROM pg_trigger t WHERE t.tgconstraint=k.oid
                 AND t.tgisinternal AND t.tgenabled IN ('O','A'))=4)";

const PAIR_SOURCE_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = ARRAY['earlier_scan_run_id','later_scan_run_id','run_id']
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>'int8'::regtype OR a.atthasdef OR a.attidentity<>'' OR NOT a.attnotnull))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[key_column.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)",
    "JOIN pg_attribute key_column ON key_column.attrelid=c.oid AND key_column.attname='run_id'
        AND NOT key_column.attisdropped"
);

const WORKLOAD_OBJECT_SOURCE_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = ARRAY['earlier_ordinal','earlier_scan_run_id','earlier_source_capture',
                     'later_ordinal','later_scan_run_id','later_source_capture','same_location']
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>CASE WHEN a.attname='same_location' THEN 'bool'::regtype ELSE 'int8'::regtype END
              OR a.atthasdef OR a.attidentity<>'' OR NOT a.attnotnull))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY(
              SELECT a.attnum FROM unnest(ARRAY['earlier_scan_run_id','earlier_ordinal',
                                                'later_scan_run_id','later_ordinal'])
                   WITH ORDINALITY AS key_part(name,slot)
              JOIN pg_attribute a ON a.attrelid=c.oid AND a.attname::text=key_part.name
                   AND NOT a.attisdropped ORDER BY key_part.slot
          ) AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)",
    ""
);

const BOUND_SNAPSHOT_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = string_to_array($2::text, ',')
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>CASE WHEN a.attname='snapshot' THEN 'bytea'::regtype ELSE 'int8'::regtype END
              OR a.atthasdef OR a.attidentity<>'' OR NOT a.attnotnull))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[key_column.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)",
    "JOIN pg_attribute key_column ON key_column.attrelid=c.oid AND key_column.attname='run_id'
        AND NOT key_column.attisdropped"
);

const OCCURRENCE_FORMAT_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = ARRAY['ordinal','run_id','sample','sequence','source_sequence']
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>CASE WHEN a.attname='sample' THEN 'bytea'::regtype ELSE 'int8'::regtype END
              OR a.atthasdef OR a.attidentity<>'' OR NOT a.attnotnull))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[sequence_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='u' AND k.conkey=ARRAY[run_key.attnum,source_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisunique AND idx.indisvalid
            AND idx.indisready AND idx.indislive)",
    "JOIN pg_attribute sequence_key ON sequence_key.attrelid=c.oid AND sequence_key.attname='sequence'
        AND NOT sequence_key.attisdropped
     JOIN pg_attribute run_key ON run_key.attrelid=c.oid AND run_key.attname='run_id'
        AND NOT run_key.attisdropped
     JOIN pg_attribute source_key ON source_key.attrelid=c.oid AND source_key.attname='source_sequence'
        AND NOT source_key.attisdropped"
);

const IDENTITY_FORMAT_PERMISSIONS: &str = table_policy!(
    " AND (SELECT array_agg(a.attname::text ORDER BY a.attname::text)
            FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped)
             = ARRAY['effective_ns','event_id','format_run_id','prior','sample_position','sequence']
      AND NOT EXISTS (
          SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
            AND (a.atttypid<>'int8'::regtype OR a.atthasdef OR a.attidentity<>''
              OR a.attnotnull<>(a.attname IN ('effective_ns','event_id','sequence'))))
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='p' AND k.conkey=ARRAY[sequence_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisprimary AND idx.indisvalid
            AND idx.indisready AND idx.indislive)
      AND EXISTS (
          SELECT 1 FROM pg_constraint k JOIN pg_index idx ON idx.indexrelid=k.conindid
          WHERE k.conrelid=c.oid AND k.contype='u' AND k.conkey=ARRAY[event_key.attnum,prior_key.attnum]
            AND k.convalidated AND NOT k.condeferrable
            AND idx.indrelid=c.oid AND idx.indisunique AND idx.indnullsnotdistinct
            AND idx.indisvalid AND idx.indisready AND idx.indislive)
      AND NOT EXISTS (
          SELECT 1 FROM (VALUES
              ('ds_private.identity_event_v1'::regclass,ARRAY[event_key.attnum],ARRAY['event_id']),
              ('ds_private.format_v1'::regclass,ARRAY[format_key.attnum],ARRAY['run_id']),
              (c.oid::regclass,ARRAY[event_key.attnum,prior_key.attnum],ARRAY['event_id','sequence'])
          ) expected(parent,keys,names)
          WHERE NOT EXISTS (
              SELECT 1 FROM pg_constraint k WHERE k.conrelid=c.oid AND k.confrelid=expected.parent
                AND k.contype='f' AND k.convalidated AND NOT k.condeferrable
                AND k.confupdtype='a' AND k.confdeltype='a' AND k.confmatchtype='s'
                AND k.conkey=expected.keys AND expected.names=ARRAY(
                  SELECT a.attname::text FROM unnest(k.confkey) WITH ORDINALITY AS key(number,position)
                  JOIN pg_attribute a ON a.attrelid=k.confrelid AND a.attnum=key.number
                    AND NOT a.attisdropped ORDER BY key.position)
                AND (SELECT count(*) FROM pg_trigger t WHERE t.tgconstraint=k.oid
                     AND t.tgisinternal AND t.tgenabled IN ('O','A'))=4))",
    "JOIN pg_attribute sequence_key ON sequence_key.attrelid=c.oid AND sequence_key.attname='sequence'
        AND NOT sequence_key.attisdropped
     JOIN pg_attribute event_key ON event_key.attrelid=c.oid AND event_key.attname='event_id'
        AND NOT event_key.attisdropped
     JOIN pg_attribute prior_key ON prior_key.attrelid=c.oid AND prior_key.attname='prior'
        AND NOT prior_key.attisdropped
     JOIN pg_attribute format_key ON format_key.attrelid=c.oid AND format_key.attname='format_run_id'
        AND NOT format_key.attisdropped"
);

pub(crate) async fn preflight(
    client: &Client,
    database: &str,
    addresses: Option<(&str, &str)>,
) -> Option<()> {
    let row = match addresses {
        None => client.query_one(UNIX_PREFLIGHT, &[&database]).await,
        Some((source, peer)) => {
            client
                .query_one(TLS_PREFLIGHT, &[&database, &source, &peer])
                .await
        }
    }
    .ok()?;
    row.try_get::<_, bool>(0).ok()?.then_some(())
}

pub(crate) async fn begin<'a>(
    client: &'a mut Client,
    lock: &str,
    tables: &[Table],
    isolation: IsolationLevel,
) -> Option<Transaction<'a>> {
    let tx = client
        .build_transaction()
        .isolation_level(isolation)
        .start()
        .await
        .ok()?;

    lock_and_check(&tx, lock, tables).await?;
    Some(tx)
}

pub(crate) async fn lock_and_check(
    tx: &Transaction<'_>,
    lock: &str,
    tables: &[Table],
) -> Option<()> {
    // Keep the checked relations stable while allowing concurrent ordinary writes.
    tx.execute(lock, &[]).await.ok()?;
    for &(table, payload, fk) in tables {
        let pair_source = [SSH_PAIR_SOURCE, OPENPGP_PAIR_SOURCE, REUSE_SOURCE]
            .iter()
            .any(|source| source.0 == table);
        let scan_source = [
            X509_SOURCE,
            OPENPGP_SOURCE,
            SSH_SOURCE,
            KEEPASS_SOURCE,
            FORMAT_LINEAGE_SOURCE,
        ]
        .iter()
        .any(|source| source.0 == table);
        let row = match table {
            name if name == IDENTITY.0 => tx.query_one(IDENTITY_PERMISSIONS, &[&table]).await,
            name if name == IDENTITY_FORMAT.0 => {
                tx.query_one(IDENTITY_FORMAT_PERMISSIONS, &[&table]).await
            }
            name if name == OCCURRENCE_FORMAT.0 => {
                tx.query_one(OCCURRENCE_FORMAT_PERMISSIONS, &[&table]).await
            }
            name if name == WORKLOAD_OBJECT_SOURCE.0 => {
                tx.query_one(WORKLOAD_OBJECT_SOURCE_PERMISSIONS, &[&table])
                    .await
            }
            _ if pair_source => tx.query_one(PAIR_SOURCE_PERMISSIONS, &[&table]).await,
            name if [
                CAPTURE_LINEAGE_COMPARISON.0,
                GNUPG_OWNERTRUST_COMPARISON.0,
                BOUND_KUBERNETES_COMPARISON.0,
            ]
            .contains(&name) =>
            {
                tx.query_one(
                    BOUND_SNAPSHOT_PERMISSIONS,
                    &[
                        &table,
                        &"earlier_scan_run_id,later_scan_run_id,run_id,snapshot",
                    ],
                )
                .await
            }
            name if [AWS_PROFILE_COMPARISON.0, CARGO_REGISTRY_COMPARISON.0].contains(&name) => {
                tx.query_one(
                    BOUND_SNAPSHOT_PERMISSIONS,
                    &[&table, &"earlier_report_id,later_report_id,run_id,snapshot"],
                )
                .await
            }
            name if name == GNUPG_KEYRING_COMPARISON.0 => {
                tx.query_one(
                    BOUND_SNAPSHOT_PERMISSIONS,
                    &[
                        &table,
                        &"earlier_report_id,key_pair_id,later_report_id,run_id,snapshot",
                    ],
                )
                .await
            }
            name if [GNUPG_OWNERTRUST.0, BOUND_KUBERNETES.0].contains(&name) => {
                tx.query_one(
                    BOUND_SNAPSHOT_PERMISSIONS,
                    &[&table, &"run_id,scan_run_id,snapshot"],
                )
                .await
            }
            name if name == X509_REQUEST_COMPARISON.0 => {
                tx.query_one(
                    BOUND_SNAPSHOT_PERMISSIONS,
                    &[
                        &table,
                        &"certificate_ordinal,request_ordinal,run_id,scan_run_id,snapshot",
                    ],
                )
                .await
            }
            _ => {
                let unique = table == WORKLOAD_RECEIPT.0;
                let kind = if unique || scan_source {
                    "int8"
                } else {
                    "bytea"
                };
                tx.query_one(TABLE_PERMISSIONS, &[&table, &payload, &kind, &unique])
                    .await
            }
        }
        .ok()?;
        if !row.try_get::<_, bool>(0).ok()? {
            return None;
        }
        if let Some((child, parent)) = fk {
            check_foreign_key(tx, child, parent, "run_id").await?;
        }
        if scan_source {
            check_foreign_key(tx, fk?.0, "ds_private.scan_v1", "scan_run_id").await?;
        }
        let pair_source = match table {
            _ if pair_source => Some(fk?.0),
            name if name == CAPTURE_LINEAGE_COMPARISON.0 => {
                Some("ds_private.capture_lineage_comparison_v1")
            }
            name if name == GNUPG_OWNERTRUST_COMPARISON.0 => {
                Some("ds_private.gnupg_ownertrust_comparison_v1")
            }
            name if name == WORKLOAD_OBJECT_SOURCE.0 => {
                Some("ds_private.workload_object_source_v1")
            }
            name if name == BOUND_KUBERNETES_COMPARISON.0 => {
                Some("ds_private.bound_kubernetes_comparison_v1")
            }
            _ => None,
        };
        if let Some(child) = pair_source {
            for column in ["earlier_scan_run_id", "later_scan_run_id"] {
                check_foreign_key(tx, child, "ds_private.scan_v1", column).await?;
            }
        }
        let report_sources = match table {
            name if name == AWS_PROFILE_COMPARISON.0 => Some((
                "ds_private.aws_profile_comparison_v1",
                "ds_private.format_lineage_v1",
            )),
            name if name == CARGO_REGISTRY_COMPARISON.0 => Some((
                "ds_private.cargo_registry_workload_comparison_v1",
                "ds_private.format_lineage_source_v1",
            )),
            name if name == GNUPG_KEYRING_COMPARISON.0 => Some((
                "ds_private.gnupg_keyring_comparison_v1",
                "ds_private.format_lineage_source_v1",
            )),
            _ => None,
        };
        if let Some((child, parent)) = report_sources {
            for column in ["earlier_report_id", "later_report_id"] {
                check_foreign_key(tx, child, parent, column).await?;
            }
        }
        if table == GNUPG_KEYRING_COMPARISON.0 {
            check_foreign_key(
                tx,
                "ds_private.gnupg_keyring_comparison_v1",
                "ds_private.openpgp_pair_source_v1",
                "key_pair_id",
            )
            .await?;
        }
        let bound_scan = match table {
            name if name == GNUPG_OWNERTRUST.0 => Some("ds_private.gnupg_ownertrust_v1"),
            name if name == BOUND_KUBERNETES.0 => Some("ds_private.bound_kubernetes_v1"),
            name if name == X509_REQUEST_COMPARISON.0 => {
                Some("ds_private.x509_request_comparison_v1")
            }
            _ => None,
        };
        if let Some(child) = bound_scan {
            check_foreign_key(tx, child, "ds_private.scan_v1", "scan_run_id").await?;
        }
    }
    Some(())
}

async fn check_foreign_key(
    tx: &Transaction<'_>,
    child: &str,
    parent: &str,
    column: &str,
) -> Option<()> {
    let row = tx
        .query_one(FOREIGN_KEY, &[&child, &parent, &column])
        .await
        .ok()?;
    row.try_get::<_, bool>(0).ok()?.then_some(())
}
