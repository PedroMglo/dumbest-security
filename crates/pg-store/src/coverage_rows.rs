//! Typed PostgreSQL coverage rows inside an already authorized transaction.
use ds_domain::coverage::Summary;
use tokio_postgres::Transaction;

const INSERT: &str = "INSERT INTO ds_private.coverage_v1(run_id,summary)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ: &str = "SELECT CASE WHEN octet_length(summary) BETWEEN 1 AND 4096 THEN summary END
    FROM ds_private.coverage_v1 WHERE run_id=$1";

pub(crate) async fn put(tx: &Transaction<'_>, id: i64, summary: &Summary) -> Option<Vec<u8>> {
    // Project into a fresh record. Never send the caller's input bytes.
    let bytes = serde_json::to_vec(summary).ok()?;
    tx.execute(INSERT, &[&id, &bytes]).await.ok()?;
    let saved = tx.query_one(READ, &[&id]).await.ok()?;
    (saved.try_get::<_, &[u8]>(0).ok()? == bytes).then_some(bytes)
}

pub(crate) async fn read(tx: &Transaction<'_>, id: i64) -> Result<Option<Summary>, ()> {
    tx.query_opt(READ, &[&id])
        .await
        .map_err(|_| ())?
        .map(|r| Summary::decode(r.try_get::<_, &[u8]>(0).map_err(|_| ())?).ok_or(()))
        .transpose()
}
