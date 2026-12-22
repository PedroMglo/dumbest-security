//! Bind a recorded format report to the authorized redacted scan.
use super::{number, Broker, ReportSql};
use ds_domain::{
    formats::{
        lineage::gradle_workloads::comparison::{
            storage::{self as gradle_archive, ReplayRequest as GradleReplayRequest, Store as _},
            Comparison as GradleComparison,
        },
        lineage::pip_tls_workloads::comparison::{storage, Comparison},
        lineage::{
            ansible_vault_workloads, apache_auth_workloads, aws_profile_workloads,
            cargo_registry_workloads, compose_workloads, file_workloads::ReviewRequest,
            git_credential_workloads, google_external_account_workloads, gradle_workloads,
            kubeconfig_workloads, maven_workloads, networkmanager_workloads,
            nginx_proxy_tls_workloads, npm_workloads, openvpn_workloads, pip_tls_workloads,
            ssh_config_workloads, systemd_workloads, transfer::Source, FormatLineage, Store as _,
        },
        FormatStore,
    },
    scan_lineage::ReferenceReceipt,
    snapshot::SnapshotReader,
    RunId,
};

const INSERT_SOURCE: &str = "INSERT INTO ds_private.format_lineage_source_v1(run_id,scan_run_id)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const SOURCE: &str = "SELECT scan_run_id FROM ds_private.format_lineage_source_v1 WHERE run_id=$1";
const PIP_TLS_COMPARISON: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.pip_tls_workload_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 149887 THEN snapshot END
        FROM ds_private.pip_tls_workload_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 149887 THEN snapshot END
        FROM ds_private.pip_tls_workload_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};
const GRADLE_COMPARISON: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.gradle_workload_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 149887 THEN snapshot END
        FROM ds_private.gradle_workload_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 149887 THEN snapshot END
        FROM ds_private.gradle_workload_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

impl Broker<'_> {
    pub(super) fn put_format_lineage_source(&mut self, run: &RunId, source: &Source) -> Option<()> {
        let scan_id = RunId::parse(&source.scan_run().to_string())?;
        if &self.read_snapshot(&scan_id).ok()?? != source.scan() {
            return None;
        }
        let lineage = source.lineage();
        self.put_format(run, lineage.format()).ok()?;
        self.put_format_lineage(run, lineage).ok()?;
        let report_run = number(run)?;
        let scan_run = i64::from(source.scan_run());
        self.rt
            .block_on(self.tx.execute(INSERT_SOURCE, &[&report_run, &scan_run]))
            .ok()?;
        (self.format_lineage_source_scan(report_run)? == scan_run).then_some(())
    }

    pub(super) fn read_format_lineage_source(&mut self, run: &RunId) -> Option<Source> {
        let scan_run = u32::try_from(self.format_lineage_source_scan(number(run)?)?).ok()?;
        let scan = self
            .read_snapshot(&RunId::parse(&scan_run.to_string())?)
            .ok()??;
        let lineage = self.read_format_lineage(run).ok()??;
        Source::new(scan_run, scan, lineage)
    }

    pub(super) fn review_npm_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<npm_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        npm_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_kubeconfig_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<kubeconfig_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        kubeconfig_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_maven_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<maven_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        maven_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_pip_tls_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<pip_tls_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        pip_tls_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_nginx_proxy_tls_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<nginx_proxy_tls_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        nginx_proxy_tls_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_aws_profile_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<aws_profile_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        aws_profile_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_gradle_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<gradle_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        gradle_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_cargo_registry_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<cargo_registry_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        cargo_registry_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_git_credential_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<git_credential_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        git_credential_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_ansible_vault_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<ansible_vault_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        ansible_vault_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_openvpn_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<openvpn_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        openvpn_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_networkmanager_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<networkmanager_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        networkmanager_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_compose_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<compose_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        compose_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_ssh_config_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<ssh_config_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        ssh_config_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_apache_auth_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<apache_auth_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        apache_auth_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_google_external_account_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<google_external_account_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        google_external_account_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn review_systemd_workloads(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<systemd_workloads::Review> {
        let (lineage, through, receipt) = self.format_workload_inputs(run, request)?;
        systemd_workloads::Review::new(lineage, request, through, receipt)
    }

    pub(super) fn replay_gradle_workload_comparison(
        &mut self,
        archive: &RunId,
        sources: &GradleReplayRequest,
    ) -> Option<GradleComparison> {
        let comparison = self.read_gradle_workload_comparison(archive).ok()??;
        let [earlier_request, later_request] = comparison.replay_requests()?;
        let [earlier_report, later_report] = sources.reports();
        let earlier = self.review_gradle_workloads(earlier_report, &earlier_request)?;
        let later = self.review_gradle_workloads(later_report, &later_request)?;
        comparison
            .matches_reviews(&earlier, &later)
            .then_some(comparison)
    }

    fn format_workload_inputs(
        &mut self,
        run: &RunId,
        request: &ReviewRequest,
    ) -> Option<(FormatLineage, i64, Option<ReferenceReceipt>)> {
        let through = self.reference_cutoff(request.references_through)?;
        let source = self.read_format_lineage_source(run)?;
        let scan_run = source.scan_run();
        let (scan, lineage) = source.into_records();
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Some((lineage, through, receipt))
    }

    fn format_lineage_source_scan(&self, run: i64) -> Option<i64> {
        self.rt
            .block_on(self.tx.query_opt(SOURCE, &[&run]))
            .ok()??
            .try_get(0)
            .ok()
    }
}

impl storage::Store for Broker<'_> {
    type Error = ();

    fn put_pip_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &Comparison,
    ) -> Result<(), ()> {
        self.put_report(&PIP_TLS_COMPARISON, run, comparison.encode().ok_or(())?)
    }

    fn read_pip_tls_workload_comparison(&self, run: &RunId) -> Result<Option<Comparison>, ()> {
        self.read_report(&PIP_TLS_COMPARISON, run, Comparison::decode_stored)
    }

    fn list_pip_tls_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<storage::Page, ()> {
        storage::Page::from_window(self.report_window(
            &PIP_TLS_COMPARISON,
            after,
            storage::PAGE_SIZE,
            Comparison::stored_summary,
        )?)
        .ok_or(())
    }
}

impl gradle_archive::Store for Broker<'_> {
    type Error = ();

    fn put_gradle_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &GradleComparison,
    ) -> Result<(), ()> {
        self.put_report(&GRADLE_COMPARISON, run, comparison.encode().ok_or(())?)
    }

    fn read_gradle_workload_comparison(&self, run: &RunId) -> Result<Option<GradleComparison>, ()> {
        self.read_report(&GRADLE_COMPARISON, run, GradleComparison::decode_stored)
    }

    fn list_gradle_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<gradle_archive::Page, ()> {
        gradle_archive::Page::from_window(self.report_window(
            &GRADLE_COMPARISON,
            after,
            gradle_archive::PAGE_SIZE,
            GradleComparison::stored_summary,
        )?)
        .ok_or(())
    }
}
