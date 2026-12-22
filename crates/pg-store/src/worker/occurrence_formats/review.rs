//! Review pinned occurrence evidence against an explicitly supplied eligibility map.
use super::{cutoff, number, scan_capture, Broker, BOTH_WATERMARKS, WATERMARK};
use ds_domain::{
    file_objects::history::{Capture, Position},
    formats::occurrence_review::{
        capture_coverage::{
            CaptureCoverage, ReadCoverage, Request as CoverageRequest, Snapshot as CoverageSnapshot,
        },
        transfer::{Eligibility, ReadEligibility, ReviewRequest, BATCH_SIZE},
        Assessment, CaptureAssessment, Coverage, CredentialSurvey, Entry, EvidenceMatches,
        Observation, Page, ReadGap, Window, PAGE_SIZE,
    },
    snapshot::{Snapshot, SnapshotReader},
    RunId,
};

const INSERT: &str = "INSERT INTO ds_private.occurrence_eligibility_v1(run_id,eligibility)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const READ: &str =
    "SELECT CASE WHEN octet_length(eligibility) BETWEEN 0 AND 19999 THEN eligibility END
    FROM ds_private.occurrence_eligibility_v1 WHERE run_id=$1";
const INVALID_POSITION: &str = "SELECT EXISTS (
    SELECT 1 FROM ds_private.occurrence_format_v1 WHERE run_id=$1
    AND (ordinal<0 OR ordinal>=$2) AND sequence<=$3)";

struct ReviewCapture {
    run: i64,
    scan: Snapshot,
    capture: Capture,
    eligibility: Vec<ReadEligibility>,
}

impl Broker<'_> {
    pub(in crate::worker) fn put_occurrence_eligibility(
        &mut self,
        run: &RunId,
        report: &Eligibility,
    ) -> Option<()> {
        let scan = self.read_snapshot(run).ok()??;
        if &scan != report.scan() {
            return None;
        }
        let run = number(run)?;
        let states = report.states_bytes();
        let count = self
            .rt
            .block_on(self.tx.execute(INSERT, &[&run, &states]))
            .ok()?;
        if count == 1 {
            return Some(());
        }
        let row = self.rt.block_on(self.tx.query_one(READ, &[&run])).ok()?;
        let saved: &[u8] = row.try_get(0).ok()?;
        (saved == states).then_some(())
    }

    pub(in crate::worker) fn review_occurrence_formats(
        &mut self,
        run: &RunId,
        request: ReviewRequest,
    ) -> Option<Page> {
        let row = self
            .rt
            .block_on(self.tx.query_one(
                if request.with_references {
                    BOTH_WATERMARKS
                } else {
                    WATERMARK
                },
                &[],
            ))
            .ok()?;
        let through = cutoff(row.try_get(0).ok()?, request.through)?;
        let references_through = if request.with_references {
            Some(cutoff(row.try_get(1).ok()?, request.references_through)?)
        } else {
            None
        };
        let saved = self.read_review_capture(run, through)?;
        if request
            .after
            .is_some_and(|after| after >= saved.capture.candidates)
        {
            return None;
        }
        let mut coverage = Coverage::default();
        let mut profile_coverage = request.filter.profile().map(|_| Coverage::default());
        let mut selected_prefixes = request.filter.read_gap().map(|_| 0u32);
        let mut evidence_matches = request.count_matches.then(EvidenceMatches::default);
        let mut assessment = match request.assess {
            Some(label) => Some(Assessment::Rule(CaptureAssessment::new(label)?)),
            None if request.assess_all => Some(Assessment::Survey(CredentialSurvey::new(
                request.filter.profile().is_some(),
            ))),
            None => None,
        };
        let mut entries = Vec::new();
        self.visit_occurrences(&saved, through, |position, observation| {
            let matches_profile = request.filter.matches_profile(position.profile);
            coverage.record(&observation);
            if let Some(counts) = profile_coverage.as_mut().filter(|_| matches_profile) {
                counts.record(&observation);
            }
            if let Some(prefixes) = selected_prefixes.as_mut().filter(|_| matches_profile) {
                *prefixes += u32::from(observation.read_gap() == Some(ReadGap::PrefixOnly));
            }
            if let Some(assessment) = &mut assessment {
                assessment.record(&observation, matches_profile)?;
            }
            let in_window = matches_profile
                && entries.len() <= PAGE_SIZE
                && request.after.is_none_or(|after| position.ordinal > after);
            let count_match = matches_profile && evidence_matches.is_some();
            if (in_window || count_match) && request.filter.includes(&observation) {
                if let Some(matches) = &mut evidence_matches {
                    matches.record(position.ordinal, request.after, &observation);
                }
                if in_window {
                    entries.push(Entry {
                        position,
                        observation,
                    });
                }
            }
            Some(())
        })?;
        let next_after = if entries.len() > PAGE_SIZE {
            entries.pop();
            entries.last().map(|entry| entry.position.ordinal)
        } else {
            None
        };
        let page = Page::new_with_read_coverage(
            saved.capture,
            coverage,
            Window {
                through,
                after: request.after,
                next_after,
                filter: request.filter,
            },
            entries,
            profile_coverage,
            selected_prefixes,
        )?;
        let page = match evidence_matches {
            Some(matches) => page.with_evidence_matches(matches)?,
            None => page,
        };
        let page = match assessment {
            Some(assessment) => assessment.attach(page)?,
            None => page,
        };
        if let Some(through) = references_through {
            let receipt = self.visible_reference_receipt(
                u32::try_from(saved.run).ok()?,
                through,
                saved.scan,
            )?;
            page.with_workload_references(through, receipt)
        } else {
            Some(page)
        }
    }

    pub(in crate::worker) fn capture_format_coverage(
        &mut self,
        request: CoverageRequest,
    ) -> Option<CoverageSnapshot> {
        let through = self.occurrence_format_cutoff(request.through)?;
        let mut captures = Vec::with_capacity(request.runs.len());
        let mut profile_reads = Vec::new();
        for run in request.runs {
            let saved = self.read_review_capture(&run, through)?;
            if request.profile.is_some_and(|profile| {
                !profile.available_in(saved.capture.profile_registry_version)
            }) {
                return None;
            }
            let mut all = ReadCoverage::default();
            let mut selected = ReadCoverage::default();
            self.visit_occurrences(&saved, through, |position, observation| {
                all.record(&observation);
                if request.profile == Some(position.profile) {
                    selected.record(&observation);
                }
                Some(())
            })?;
            captures.push(CaptureCoverage {
                capture: saved.capture,
                coverage: all.coverage,
                prefix_observed: all.prefix_observed,
            });
            if request.profile.is_some() {
                profile_reads.push(selected);
            }
        }
        let snapshot = CoverageSnapshot::new(through, captures)?;
        match request.profile {
            Some(profile) => snapshot.with_profile(profile, profile_reads),
            None => Some(snapshot),
        }
    }

    fn read_review_capture(&mut self, run: &RunId, through: i64) -> Option<ReviewCapture> {
        let scan = self.read_snapshot(run).ok()??;
        let run = number(run)?;
        let capture = scan_capture(run, &scan)?;
        let invalid_position: bool = self
            .rt
            .block_on(self.tx.query_one(
                INVALID_POSITION,
                &[&run, &i64::from(capture.candidates), &through],
            ))
            .ok()?
            .try_get(0)
            .ok()?;
        if invalid_position {
            return None;
        }
        let row = self.rt.block_on(self.tx.query_one(READ, &[&run])).ok()?;
        let eligibility = Eligibility::read_states(&scan, row.try_get(0).ok()?)?;
        Some(ReviewCapture {
            run,
            scan,
            capture,
            eligibility,
        })
    }

    fn visit_occurrences(
        &self,
        saved: &ReviewCapture,
        through: i64,
        mut visit: impl FnMut(Position, Observation) -> Option<()>,
    ) -> Option<()> {
        for (page, states) in saved.eligibility.chunks(BATCH_SIZE).enumerate() {
            let first = (page * BATCH_SIZE) as i64;
            let ordinals = (first..first + states.len() as i64).collect::<Vec<_>>();
            let observations =
                self.visible_occurrence_formats(saved.run, &saved.scan, &ordinals, through)?;
            for ((&state, ordinal), observed) in states.iter().zip(ordinals).zip(observations) {
                let ordinal = u32::try_from(ordinal).ok()?;
                let profile = saved.scan.profile_at(ordinal)?;
                let observation = match observed {
                    Some(evidence) if state.accepts(&evidence.source.sample) => {
                        Observation::Observed {
                            sequence: evidence.sequence,
                            sample: evidence.source.sample,
                        }
                    }
                    Some(_) => return None,
                    None => state.unobserved(),
                };
                visit(Position { ordinal, profile }, observation)?;
            }
        }
        Some(())
    }
}
