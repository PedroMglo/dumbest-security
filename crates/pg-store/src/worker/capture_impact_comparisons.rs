//! Persist and replay explicit comparisons through the confined broker.
use super::{number, Broker, ReportSql};
use ds_domain::{
    formats::occurrence_review::capture_impact::comparison::{storage, Comparison, Request},
    RunId,
};

pub(super) const TABLE: crate::database_policy::Table =
    ("capture_impact_comparison_v1", "snapshot", None);

const SQL: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.capture_impact_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 532608 THEN snapshot END
        FROM ds_private.capture_impact_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 532608 THEN snapshot END
        FROM ds_private.capture_impact_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

fn replay_request(pair: &Comparison) -> Option<Request> {
    pair.replay_request(|capture| {
        let run = RunId::parse(&capture.sequence.to_string())?;
        number(&run)?;
        Some(run)
    })
}

impl Broker<'_> {
    fn checked_replay_request(&mut self, saved: &Comparison) -> Option<Request> {
        let request = replay_request(saved)?;
        (self.compare_capture_format_impact(&request)? == *saved).then_some(request)
    }

    pub(super) fn replay_capture_impact_comparison(&mut self, run: &RunId) -> Option<Comparison> {
        use storage::Store as _;

        let saved = self.read_capture_impact_comparison(run).ok()??;
        self.checked_replay_request(&saved)?;
        Some(saved)
    }

    pub(super) fn save_capture_impact_comparison(
        &mut self,
        run: &RunId,
        mut request: Request,
    ) -> Option<(i64, i64)> {
        use storage::Store as _;

        let saved = match self.read_capture_impact_comparison(run).ok()? {
            Some(saved) => saved,
            None => {
                let pair = self.compare_capture_format_impact(&request)?;
                let bytes = pair.encode()?;
                let id = number(run)?;
                let inserted = self
                    .rt
                    .block_on(self.tx.execute(SQL.insert, &[&id, &bytes]))
                    .ok()?;
                if inserted == 1 {
                    let pinned = replay_request(&pair)?;
                    return Some((pinned.through?, pinned.references_through?));
                }
                // A concurrent writer may have pinned different journal heads.
                self.read_capture_impact_comparison(run).ok()??
            }
        };
        let pinned = self.checked_replay_request(&saved)?;
        request.through = request.through.or(pinned.through);
        request.references_through = request.references_through.or(pinned.references_through);
        (request == pinned).then_some((pinned.through?, pinned.references_through?))
    }
}

impl storage::Store for Broker<'_> {
    type Error = ();

    fn put_capture_impact_comparison(&mut self, run: &RunId, pair: &Comparison) -> Result<(), ()> {
        self.put_report(&SQL, run, pair.encode().ok_or(())?)
    }

    fn read_capture_impact_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        self.read_report(&SQL, run, Comparison::decode_stored)
    }

    fn list_capture_impact_comparisons(&self, after: Option<&RunId>) -> Result<storage::Page, ()> {
        storage::Page::from_window(self.report_window(
            &SQL,
            after,
            storage::PAGE_SIZE,
            Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}
