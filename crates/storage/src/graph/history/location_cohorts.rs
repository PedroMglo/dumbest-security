use super::{
    LocationCohort, LocationCohortDifference, SqliteGraphCatalog, MAX_LOCATION_COVERAGE_CAPTURES,
};
use crate::StorageError::{self, Corrupt, InvalidRecord};
use ds_domain::coverage::location_comparison::MAX_COMPARISON_OBSERVATIONS;
use ds_domain::RunId;
use rusqlite::{params, Statement};
use std::collections::BTreeSet;

const MAX_RANGE_OBSERVATIONS: u64 = 500_000;
const RANGE_WIDTH: u16 = 8;

struct CohortSelection {
    runs_json: String,
    first_sequence: i64,
    last_sequence: i64,
    coverage: LocationCohort,
}

impl SqliteGraphCatalog {
    /// Compare two ordered groups without assuming their scopes are disjoint.
    /// Indexed tag ranges bound the temporary data required for deduplication.
    pub fn location_cohort_difference(
        &self,
        earlier: &[RunId],
        later: &[RunId],
    ) -> Result<LocationCohortDifference, StorageError> {
        let tx = self
            .connection
            .unchecked_transaction()
            .map_err(|_| Corrupt)?;
        let mut registry = None;
        let mut earlier = self.location_cohort_selection(earlier, &mut registry)?;
        let mut later = self.location_cohort_selection(later, &mut registry)?;
        if earlier.last_sequence >= later.first_sequence {
            return Err(InvalidRecord);
        }
        let observation_count = earlier.coverage.observations + later.coverage.observations;
        if observation_count > MAX_COMPARISON_OBSERVATIONS {
            return Err(InvalidRecord);
        }

        let mut statement = tx
            .prepare(
                "WITH selected AS (
                SELECT value AS snapshot_id, 1 AS earlier FROM json_each(?1)
                UNION ALL
                SELECT value, 0 FROM json_each(?2)
             ), bounded AS (
                SELECT location_tag, earlier
                FROM selected CROSS JOIN locations
                ON locations.snapshot_id=selected.snapshot_id
                WHERE location_tag>=?3 AND location_tag<?4
                LIMIT ?5
             ), deduplicated AS (
                SELECT count(*) AS observations, sum(earlier) AS earlier_observations
                FROM bounded GROUP BY location_tag
             )
             SELECT coalesce(sum(earlier_observations),0),
                    coalesce(sum(observations-earlier_observations),0),
                    coalesce(sum(earlier_observations>0),0),
                    coalesce(sum(earlier_observations<observations),0),
                    coalesce(sum(earlier_observations>0 AND earlier_observations<observations),0)
             FROM deduplicated",
            )
            .map_err(|_| Corrupt)?;
        let mut counts = RangeCounts::default();
        let width = if observation_count <= MAX_RANGE_OBSERVATIONS {
            256
        } else {
            RANGE_WIDTH
        };
        for start in (0..256).step_by(usize::from(width)) {
            let range = RangeCounts::query(
                &mut statement,
                &earlier.runs_json,
                &later.runs_json,
                start,
                start + width,
            )?;
            counts.earlier_observations += range.earlier_observations;
            counts.later_observations += range.later_observations;
            counts.earlier_distinct += range.earlier_distinct;
            counts.later_distinct += range.later_distinct;
            counts.shared += range.shared;
        }
        if counts.earlier_observations != earlier.coverage.observations
            || counts.later_observations != later.coverage.observations
        {
            return Err(Corrupt);
        }
        earlier.coverage.distinct_locations = counts.earlier_distinct;
        later.coverage.distinct_locations = counts.later_distinct;
        Ok(LocationCohortDifference {
            earlier: earlier.coverage,
            later: later.coverage,
            shared_locations: counts.shared,
            only_observed_earlier: counts
                .earlier_distinct
                .checked_sub(counts.shared)
                .ok_or(Corrupt)?,
            only_observed_later: counts
                .later_distinct
                .checked_sub(counts.shared)
                .ok_or(Corrupt)?,
            absence_is_not_proof: true,
        })
    }

    fn location_cohort_selection(
        &self,
        runs: &[RunId],
        registry: &mut Option<u32>,
    ) -> Result<CohortSelection, StorageError> {
        if runs.is_empty() || runs.len() > MAX_LOCATION_COVERAGE_CAPTURES {
            return Err(InvalidRecord);
        }
        let unique: BTreeSet<_> = runs.iter().map(RunId::as_str).collect();
        if unique.len() != runs.len() {
            return Err(InvalidRecord);
        }
        let mut first_sequence = i64::MAX;
        let mut last_sequence = 0;
        let mut observations = 0u64;
        let mut partial_captures = 0;
        for run in runs {
            let (sequence, summary) = self.sequenced_coverage(run)?.ok_or(InvalidRecord)?;
            if summary.profile_registry_version
                != *registry.get_or_insert(summary.profile_registry_version)
            {
                return Err(InvalidRecord);
            }
            first_sequence = first_sequence.min(sequence);
            last_sequence = last_sequence.max(sequence);
            observations = observations
                .checked_add(summary.unique_candidates)
                .filter(|&count| count <= MAX_COMPARISON_OBSERVATIONS)
                .ok_or(InvalidRecord)?;
            partial_captures += usize::from(!summary.complete_within_requested_scope);
        }
        Ok(CohortSelection {
            runs_json: serde_json::to_string(&unique).map_err(|_| InvalidRecord)?,
            first_sequence,
            last_sequence,
            coverage: LocationCohort {
                captures: runs.len(),
                partial_captures,
                observations,
                distinct_locations: 0,
            },
        })
    }
}

#[derive(Default)]
struct RangeCounts {
    earlier_observations: u64,
    later_observations: u64,
    earlier_distinct: u64,
    later_distinct: u64,
    shared: u64,
}

impl RangeCounts {
    fn query(
        statement: &mut Statement<'_>,
        earlier: &str,
        later: &str,
        start: u16,
        end: u16,
    ) -> Result<Self, StorageError> {
        let mut lower = [0u8; 32];
        lower[0] = start as u8;
        let mut upper = [0u8; 32];
        let beyond_last_tag = [0xffu8; 33];
        let upper: &[u8] = if end == 256 {
            &beyond_last_tag
        } else {
            upper[0] = end as u8;
            &upper
        };
        let result = statement
            .query_row(
                params![
                    earlier,
                    later,
                    lower.as_slice(),
                    upper,
                    MAX_RANGE_OBSERVATIONS + 1
                ],
                |row| {
                    Ok(Self {
                        earlier_observations: row.get(0)?,
                        later_observations: row.get(1)?,
                        earlier_distinct: row.get(2)?,
                        later_distinct: row.get(3)?,
                        shared: row.get(4)?,
                    })
                },
            )
            .map_err(|_| Corrupt)?;
        if result.earlier_observations + result.later_observations > MAX_RANGE_OBSERVATIONS {
            return Err(InvalidRecord);
        }
        Ok(result)
    }
}
