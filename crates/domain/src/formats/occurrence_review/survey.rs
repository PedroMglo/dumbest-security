//! Credential rules assessed at one capture and observation cutoff.
use super::{CaptureAssessment, Coverage, Entry, FormatEvidence, Observation, Page};
use crate::wire;
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSurvey {
    #[serde(deserialize_with = "wire::records")]
    capture: Vec<CaptureAssessment>,
    #[serde(
        default,
        deserialize_with = "read_profile",
        skip_serializing_if = "Option::is_none"
    )]
    profile: Option<Vec<CaptureAssessment>>,
}

fn read_profile<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<CaptureAssessment>>, D::Error> {
    wire::records(d).map(Some)
}

impl CredentialSurvey {
    pub fn new(with_profile: bool) -> Self {
        let empty = || {
            FormatEvidence::credential_observations()
                .filter_map(CaptureAssessment::new)
                .collect()
        };
        Self {
            capture: empty(),
            profile: with_profile.then(empty),
        }
    }

    pub fn capture(&self) -> &[CaptureAssessment] {
        &self.capture
    }

    pub fn profile(&self) -> Option<&[CaptureAssessment]> {
        self.profile.as_deref()
    }

    pub fn has_unassessed(&self) -> bool {
        self.profile()
            .unwrap_or_else(|| self.capture())
            .iter()
            .any(|rule| rule.counts().unassessed > 0)
    }

    /// Combine validated assessments from disjoint captures at the same cutoff.
    pub fn combined(&self, other: &Self) -> Option<Self> {
        fn combine_rows(
            left: &[CaptureAssessment],
            right: &[CaptureAssessment],
        ) -> Option<Vec<CaptureAssessment>> {
            if left.len() != right.len() {
                return None;
            }
            left.iter().zip(right).map(|(a, b)| a.combined(b)).collect()
        }

        let profile = match (self.profile(), other.profile()) {
            (None, None) => None,
            (Some(left), Some(right)) => Some(combine_rows(left, right)?),
            _ => return None,
        };
        Some(Self {
            capture: combine_rows(self.capture(), other.capture())?,
            profile,
        })
    }

    fn record(&mut self, observation: &Observation, matches_profile: bool) -> Option<()> {
        let mut profile = self.profile.as_mut().filter(|_| matches_profile);
        for (index, assessment) in self.capture.iter_mut().enumerate() {
            let status = observation.credential_status(assessment.label())?;
            assessment.include(status)?;
            if let Some(profile) = &mut profile {
                profile.get_mut(index)?.include(status)?;
            }
        }
        Some(())
    }

    pub(super) fn validate(
        &self,
        coverage: Coverage,
        profile_coverage: Option<Coverage>,
        items: &[Entry],
    ) -> Option<()> {
        let validate = |assessments: &[CaptureAssessment], coverage| {
            let labels = || assessments.iter().map(CaptureAssessment::label);
            (labels().eq(FormatEvidence::credential_observations())
                || labels().eq(FormatEvidence::credential_observations_at(
                    super::super::NGINX_SESSION_TICKET_KEY_RULE_VERSION,
                )))
                && assessments
                    .iter()
                    .all(|assessment| assessment.validate(coverage, items).is_some())
        };
        if !validate(&self.capture, coverage) {
            return None;
        }
        match (self.profile(), profile_coverage) {
            (None, None) => Some(()),
            (Some(profile), Some(coverage))
                if profile.len() == self.capture.len()
                    && validate(profile, coverage)
                    && self
                        .capture
                        .iter()
                        .zip(profile)
                        .all(|(all, selected)| all.supports(selected)) =>
            {
                Some(())
            }
            _ => None,
        }
    }
}

/// Accumulate assessments as the catalog visits the selected capture once.
pub enum Assessment {
    Rule(CaptureAssessment),
    Survey(CredentialSurvey),
}

impl Assessment {
    pub fn record(&mut self, observation: &Observation, matches_profile: bool) -> Option<()> {
        match self {
            Self::Rule(assessment) => assessment.record(observation),
            Self::Survey(survey) => survey.record(observation, matches_profile),
        }
    }

    pub fn attach(self, mut page: Page) -> Option<Page> {
        match self {
            Self::Rule(assessment) => return page.with_capture_assessment(assessment),
            Self::Survey(survey) => page.credential_survey = Some(survey),
        }
        page.checked()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_surveys_keep_the_complete_rule_set_of_their_version() {
        let mut survey = CredentialSurvey::new(true);
        let validate = |survey: &CredentialSurvey| {
            survey.validate(Coverage::default(), Some(Coverage::default()), &[])
        };
        assert!(validate(&survey).is_some());
        survey.capture.pop();
        assert!(validate(&survey).is_none());
        survey.capture.pop();
        assert!(validate(&survey).is_none());
        survey
            .profile
            .as_mut()
            .unwrap()
            .truncate(survey.capture.len());
        assert!(validate(&survey).is_some());
    }
}
