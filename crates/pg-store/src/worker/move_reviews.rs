//! Store only the producer's redacted move-review observations.
use super::{Broker, ReportSql};
use ds_domain::{
    file_objects::move_review::{storage, Review},
    RunId,
};

const SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.move_review_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 18431 THEN snapshot END
        FROM ds_private.move_review_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 18431 THEN snapshot END
        FROM ds_private.move_review_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

impl storage::Store for Broker<'_> {
    type Error = ();

    fn put_move_review(&mut self, run: &RunId, review: &Review) -> Result<(), ()> {
        self.put_report(&SQL, run, review.encode().ok_or(())?)
    }

    fn read_move_review(&self, run: &RunId) -> Result<Option<Review>, ()> {
        self.read_report(&SQL, run, Review::decode_stored)
    }

    fn list_move_reviews(&self, after: Option<&RunId>) -> Result<storage::Page, ()> {
        storage::Page::from_window(self.report_window(
            &SQL,
            after,
            storage::PAGE_SIZE,
            Review::stored_summary,
        )?)
        .ok_or(())
    }
}
