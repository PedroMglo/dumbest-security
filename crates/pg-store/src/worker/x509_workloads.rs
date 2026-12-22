//! Link a redacted certificate proof to a stored scan and replay its reference receipt.
use super::{number, Broker, ReportSql};
use ds_domain::{
    formats::lineage::FormatLineage,
    scan_lineage::ReferenceReceipt,
    snapshot::SnapshotReader,
    x509::{
        apache_tls,
        comparison::{Comparison as Certificates, Store as _},
        java_tls::workloads::{
            self as java_review,
            comparison::{storage as java_store, Comparison as JavaComparison},
        },
        nginx_tls,
        postgres_tls::{
            comparison::{storage as client_store, Comparison as PostgresClientComparison},
            Review as PostgresTlsReview,
        },
        systemd,
        workloads::{
            transfer::{matches_capture, ProofSource, ReviewRequest},
            Review,
        },
        TlsWorkloadRequest, X509Snapshot, X509Store,
    },
    RunId,
};

const INSERT_SOURCE: &str = "INSERT INTO ds_private.x509_source_v1(run_id,scan_run_id)
    VALUES ($1,$2) ON CONFLICT DO NOTHING";
const SOURCE: &str = "SELECT scan_run_id FROM ds_private.x509_source_v1 WHERE run_id=$1";

struct TlsWorkloadInputs {
    lineage: FormatLineage,
    proof: X509Snapshot,
    scan: u32,
    through: i64,
    receipt: Option<ReferenceReceipt>,
}

const INSERT_APACHE_COMPARISON: &str =
    "INSERT INTO ds_private.apache_tls_certificate_comparison_v1(run_id,snapshot)
     VALUES ($1,$2) ON CONFLICT DO NOTHING";
const APACHE_COMPARISON: &str =
    "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND $2 THEN snapshot END
     FROM ds_private.apache_tls_certificate_comparison_v1 WHERE run_id=$1";
const _: () = assert!(apache_tls::comparison::storage::MAX_STORED_BYTES == 108_928);
const APACHE_COMPARISON_LIMIT: i32 = apache_tls::comparison::storage::MAX_STORED_BYTES as i32;

const INSERT_NGINX_COMPARISON: &str =
    "INSERT INTO ds_private.nginx_tls_certificate_comparison_v1(run_id,snapshot)
     VALUES ($1,$2) ON CONFLICT DO NOTHING";
const NGINX_COMPARISON: &str =
    "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND $2 THEN snapshot END
     FROM ds_private.nginx_tls_certificate_comparison_v1 WHERE run_id=$1";
const _: () = assert!(nginx_tls::comparison::storage::MAX_STORED_BYTES == 197_376);
const NGINX_COMPARISON_LIMIT: i32 = nginx_tls::comparison::storage::MAX_STORED_BYTES as i32;

const INSERT_CLIENT_COMPARISON: &str =
    "INSERT INTO ds_private.postgres_client_certificate_comparison_v1(run_id,snapshot)
     VALUES ($1,$2) ON CONFLICT DO NOTHING";
const CLIENT_COMPARISON: &str =
    "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND $2 THEN snapshot END
     FROM ds_private.postgres_client_certificate_comparison_v1 WHERE run_id=$1";
const _: () = assert!(client_store::MAX_STORED_BYTES == 125_312);
const CLIENT_COMPARISON_LIMIT: i32 = client_store::MAX_STORED_BYTES as i32;

const _: () = assert!(java_store::MAX_STORED_BYTES == 110_336);
const JAVA_TLS_COMPARISON: ReportSql = ReportSql {
    insert: "INSERT INTO ds_private.java_tls_workload_comparison_v1(run_id,snapshot)
        VALUES ($1,$2) ON CONFLICT DO NOTHING",
    read: "SELECT CASE WHEN octet_length(snapshot) BETWEEN 1 AND 110336 THEN snapshot END
        FROM ds_private.java_tls_workload_comparison_v1 WHERE run_id=$1",
    list: "SELECT run_id, CASE WHEN octet_length(snapshot) BETWEEN 1 AND 110336 THEN snapshot END
        FROM ds_private.java_tls_workload_comparison_v1 WHERE run_id>$1 ORDER BY run_id LIMIT $2",
};

impl Broker<'_> {
    pub(super) fn put_x509_source(&mut self, run: &RunId, source: &ProofSource) -> Option<()> {
        let scan_run = source.scan_run();
        let scan_id = RunId::parse(&scan_run.to_string())?;
        let scan = self.read_snapshot(&scan_id).ok()??;
        if &scan != source.scan() {
            return None;
        }
        self.put_x509(run, source.proof()).ok()?;
        let run = number(run)?;
        let scan_run = i64::from(scan_run);
        self.rt
            .block_on(self.tx.execute(INSERT_SOURCE, &[&run, &scan_run]))
            .ok()?;
        (self.x509_source_scan(run)? == scan_run).then_some(())
    }

    pub(super) fn review_x509_workloads(
        &mut self,
        run: &RunId,
        request: ReviewRequest,
    ) -> Option<Review> {
        let (proof, through, receipt) = self.x509_review_inputs(run, request.references_through)?;
        Review::new(proof, request.known_at.as_deref(), through, receipt)
    }

    pub(super) fn review_java_tls_workloads(
        &mut self,
        run: &RunId,
        request: &java_review::ReviewRequest,
    ) -> Option<java_review::Review> {
        let (inventory, through, receipt) =
            self.x509_review_inputs(run, request.references_through)?;
        java_review::Review::new(inventory, request, through, receipt)
    }

    pub(super) fn review_systemd_certificates(
        &mut self,
        configuration: &RunId,
        request: &systemd::Request,
    ) -> Option<systemd::Review> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        systemd::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
    }

    pub(super) fn review_nginx_tls_certificates(
        &mut self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Option<nginx_tls::Review> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
    }

    pub(super) fn compare_nginx_tls_certificates(
        &mut self,
        request: nginx_tls::comparison::Request,
    ) -> Option<nginx_tls::comparison::Comparison> {
        self.nginx_tls_comparison(&request)
            .map(|(comparison, _)| comparison)
    }

    pub(super) fn review_nginx_trust_bundle(
        &mut self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Option<nginx_tls::trust_bundle::Review> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::trust_bundle::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
    }

    pub(super) fn review_nginx_crls(
        &mut self,
        configuration: &RunId,
        request: &nginx_tls::Request,
    ) -> Option<nginx_tls::revocation::Review> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        nginx_tls::revocation::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
    }

    pub(super) fn review_apache_crls(
        &mut self,
        configuration: &RunId,
        request: &TlsWorkloadRequest,
    ) -> Option<apache_tls::revocation::Review> {
        let inputs = self.tls_workload_inputs(configuration, request)?;
        apache_tls::revocation::Review::new(
            inputs.lineage,
            inputs.proof,
            request,
            inputs.through,
            inputs.receipt,
        )
    }

    fn nginx_tls_comparison(
        &mut self,
        request: &nginx_tls::comparison::Request,
    ) -> Option<(nginx_tls::comparison::Comparison, [RunId; 2])> {
        let certificates = self.read_x509_comparison(&request.certificates).ok()??;
        let mut review = |endpoint: &nginx_tls::comparison::EndpointRequest| {
            let inputs = self.tls_workload_inputs(&endpoint.configuration, &endpoint.review)?;
            let review = nginx_tls::Review::new(
                inputs.lineage,
                inputs.proof,
                &endpoint.review,
                inputs.through,
                inputs.receipt,
            )?;
            Some((review, inputs.scan))
        };
        let (earlier, left) = review(&request.earlier)?;
        let (later, right) = review(&request.later)?;
        if left == right {
            return None;
        }
        let comparison = nginx_tls::comparison::Comparison::new(
            certificates,
            earlier,
            later,
            request.pairing.clone(),
        )?;
        let scans = [
            RunId::parse(&left.to_string())?,
            RunId::parse(&right.to_string())?,
        ];
        Some((comparison, scans))
    }

    pub(super) fn put_nginx_tls_certificate_comparison(
        &mut self,
        run: &RunId,
        request: nginx_tls::comparison::Request,
    ) -> Option<()> {
        let id = number(run)?;
        if let Some(bytes) = self.nginx_tls_comparison_bytes(id)? {
            self.replay_nginx_tls_comparison(&bytes, Some(&request))?;
            return Some(());
        }
        let (comparison, scans) = self.nginx_tls_comparison(&request)?;
        let bytes =
            nginx_tls::comparison::storage::Stored::new(request, scans, comparison)?.encode()?;
        self.rt
            .block_on(self.tx.execute(INSERT_NGINX_COMPARISON, &[&id, &bytes]))
            .ok()?;
        (self.nginx_tls_comparison_bytes(id)?? == bytes).then_some(())
    }

    pub(super) fn read_nginx_tls_certificate_comparison(
        &mut self,
        run: &RunId,
    ) -> Option<nginx_tls::comparison::Comparison> {
        let bytes = self.nginx_tls_comparison_bytes(number(run)?)??;
        self.replay_nginx_tls_comparison(&bytes, None)
    }

    fn nginx_tls_comparison_bytes(&self, id: i64) -> Option<Option<Vec<u8>>> {
        let row = self
            .rt
            .block_on(
                self.tx
                    .query_opt(NGINX_COMPARISON, &[&id, &NGINX_COMPARISON_LIMIT]),
            )
            .ok()?;
        match row {
            Some(row) => Some(Some(row.try_get(0).ok()?)),
            None => Some(None),
        }
    }

    fn replay_nginx_tls_comparison(
        &mut self,
        bytes: &[u8],
        retry: Option<&nginx_tls::comparison::Request>,
    ) -> Option<nginx_tls::comparison::Comparison> {
        let archive = nginx_tls::comparison::storage::Stored::decode_stored(bytes)?;
        if retry.is_some_and(|request| !archive.accepts(request)) {
            return None;
        }
        let (comparison, scans) = self.nginx_tls_comparison(archive.request())?;
        archive.replay(scans, comparison)
    }

    fn tls_workload_inputs(
        &mut self,
        configuration: &RunId,
        request: &TlsWorkloadRequest,
    ) -> Option<TlsWorkloadInputs> {
        let through = self.reference_cutoff(request.references_through)?;
        let source = self.read_format_lineage_source(configuration)?;
        let scan_run = source.scan_run();
        let certificate_report = request.certificate_report()?;
        if self.x509_source_scan(number(&certificate_report)?)? != i64::from(scan_run) {
            return None;
        }
        let proof = self.read_x509(&certificate_report).ok()??;
        let (scan, lineage) = source.into_records();
        if !matches_capture(&scan, &proof) {
            return None;
        }
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Some(TlsWorkloadInputs {
            lineage,
            proof,
            scan: scan_run,
            through,
            receipt,
        })
    }

    pub(super) fn review_postgres_tls_certificates(
        &mut self,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Option<PostgresTlsReview> {
        self.postgres_tls_review(configuration, certificate_report)
            .map(|(review, _)| review)
    }

    fn postgres_tls_review(
        &mut self,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Option<(PostgresTlsReview, RunId)> {
        let (configuration, proof, scan) =
            self.tls_review_sources(configuration, certificate_report)?;
        Some((PostgresTlsReview::new(configuration, proof)?, scan))
    }

    pub(super) fn review_apache_tls_certificate(
        &mut self,
        configuration: &RunId,
        request: &apache_tls::ReviewRequest,
    ) -> Option<apache_tls::Review> {
        let (configuration, proof, _) =
            self.tls_review_sources(configuration, &request.certificate_report()?)?;
        apache_tls::Review::new(configuration, proof, request.declaration)
    }

    pub(super) fn compare_apache_tls_certificates(
        &mut self,
        request: &apache_tls::comparison::Request,
    ) -> Option<apache_tls::comparison::Comparison> {
        self.apache_tls_comparison(request)
            .map(|(comparison, _)| comparison)
    }

    fn apache_tls_comparison(
        &mut self,
        request: &apache_tls::comparison::Request,
    ) -> Option<(apache_tls::comparison::Comparison, [RunId; 2])> {
        let certificates = self.read_x509_comparison(&request.certificates).ok()??;
        let mut review = |endpoint: &apache_tls::comparison::Endpoint| {
            let (configuration, proof, scan) =
                self.tls_review_sources(&endpoint.configuration, &endpoint.proof)?;
            let review = apache_tls::Review::new(configuration, proof, endpoint.declaration)?;
            Some((review, scan))
        };
        let (earlier, earlier_scan) = review(&request.earlier)?;
        let (later, later_scan) = review(&request.later)?;
        if earlier_scan == later_scan {
            return None;
        }
        let comparison = apache_tls::comparison::Comparison::new(certificates, earlier, later)?;
        Some((comparison, [earlier_scan, later_scan]))
    }

    pub(super) fn put_apache_tls_certificate_comparison(
        &mut self,
        run: &RunId,
        request: apache_tls::comparison::Request,
    ) -> Option<()> {
        let (comparison, scans) = self.apache_tls_comparison(&request)?;
        let bytes =
            apache_tls::comparison::storage::Stored::new(request, scans, comparison)?.encode()?;
        let id = number(run)?;
        self.rt
            .block_on(self.tx.execute(INSERT_APACHE_COMPARISON, &[&id, &bytes]))
            .ok()?;
        let row = self.apache_tls_comparison_row(run)?;
        (row.try_get::<_, &[u8]>(0).ok()? == bytes).then_some(())
    }

    pub(super) fn read_apache_tls_certificate_comparison(
        &mut self,
        run: &RunId,
    ) -> Option<apache_tls::comparison::Comparison> {
        let row = self.apache_tls_comparison_row(run)?;
        let stored = apache_tls::comparison::storage::Stored::decode_stored(row.try_get(0).ok()?)?;
        let (comparison, scans) = self.apache_tls_comparison(stored.request())?;
        stored.replay(scans, comparison)
    }

    fn apache_tls_comparison_row(&self, run: &RunId) -> Option<tokio_postgres::Row> {
        self.rt
            .block_on(self.tx.query_opt(
                APACHE_COMPARISON,
                &[&number(run)?, &APACHE_COMPARISON_LIMIT],
            ))
            .ok()?
    }

    fn tls_review_sources(
        &mut self,
        configuration: &RunId,
        certificate_report: &RunId,
    ) -> Option<(FormatLineage, X509Snapshot, RunId)> {
        let configuration = self.read_format_lineage_source(configuration)?;
        let proof_scan = self.x509_source_scan(number(certificate_report)?)?;
        if i64::from(configuration.scan_run()) != proof_scan {
            return None;
        }
        let proof = self.read_x509(certificate_report).ok()??;
        if !matches_capture(configuration.scan(), &proof) {
            return None;
        }
        let scan = RunId::parse(&proof_scan.to_string())?;
        Some((configuration.into_lineage(), proof, scan))
    }

    fn postgres_client_comparison_sources(
        &mut self,
        request: &client_store::Request,
    ) -> Option<(Certificates, [(PostgresTlsReview, RunId); 2])> {
        let certificates = self.read_x509_comparison(request.certificates()).ok()??;
        let [[earlier_configuration, earlier_proof], [later_configuration, later_proof]] =
            request.reviews();
        Some((
            certificates,
            [
                self.postgres_tls_review(earlier_configuration, earlier_proof)?,
                self.postgres_tls_review(later_configuration, later_proof)?,
            ],
        ))
    }

    pub(super) fn put_postgres_client_certificate_comparison(
        &mut self,
        run: &RunId,
        request: client_store::Request,
    ) -> Option<()> {
        let (certificates, reviews) = self.postgres_client_comparison_sources(&request)?;
        let bytes = client_store::Stored::new(request, certificates, reviews)?.encode()?;
        let id = number(run)?;
        self.rt
            .block_on(self.tx.execute(INSERT_CLIENT_COMPARISON, &[&id, &bytes]))
            .ok()?;
        let row = self.postgres_client_comparison_row(run)?;
        (row.try_get::<_, &[u8]>(0).ok()? == bytes).then_some(())
    }

    fn postgres_client_comparison_row(&self, run: &RunId) -> Option<tokio_postgres::Row> {
        self.rt
            .block_on(self.tx.query_opt(
                CLIENT_COMPARISON,
                &[&number(run)?, &CLIENT_COMPARISON_LIMIT],
            ))
            .ok()?
    }

    pub(super) fn read_postgres_client_certificate_comparison(
        &mut self,
        run: &RunId,
    ) -> Option<PostgresClientComparison> {
        let row = self.postgres_client_comparison_row(run)?;
        let stored = client_store::Stored::decode_stored(row.try_get(0).ok()?)?;
        let (certificates, reviews) = self.postgres_client_comparison_sources(stored.request())?;
        stored.replay(certificates, reviews)
    }

    pub(super) fn replay_java_tls_workload_comparison(
        &mut self,
        archive: &RunId,
        sources: &java_store::ReplayRequest,
    ) -> Option<JavaComparison> {
        use java_store::Store;

        let comparison = self.read_java_tls_workload_comparison(archive).ok()??;
        let certificates = self.read_x509_comparison(&sources.certificates).ok()??;
        let [earlier_request, later_request] = comparison.replay_requests()?;
        let [earlier, later] = sources.inventories();
        let earlier = self.review_java_tls_workloads(earlier, &earlier_request)?;
        let later = self.review_java_tls_workloads(later, &later_request)?;
        comparison
            .matches_sources(&certificates, &earlier, &later)
            .then_some(comparison)
    }

    fn x509_review_inputs(
        &mut self,
        run: &RunId,
        references_through: Option<i64>,
    ) -> Option<(X509Snapshot, i64, Option<ReferenceReceipt>)> {
        let through = self.reference_cutoff(references_through)?;
        let scan_run = u32::try_from(self.x509_source_scan(number(run)?)?).ok()?;
        let scan = self
            .read_snapshot(&RunId::parse(&scan_run.to_string())?)
            .ok()??;
        let proof = self.read_x509(run).ok()??;
        if !matches_capture(&scan, &proof) {
            return None;
        }
        let receipt = self.visible_reference_receipt(scan_run, through, scan)?;
        Some((proof, through, receipt))
    }

    fn x509_source_scan(&self, run: i64) -> Option<i64> {
        self.rt
            .block_on(self.tx.query_opt(SOURCE, &[&run]))
            .ok()??
            .try_get(0)
            .ok()
    }
}

impl java_store::Store for Broker<'_> {
    type Error = ();

    fn put_java_tls_workload_comparison(
        &mut self,
        run: &RunId,
        comparison: &JavaComparison,
    ) -> Result<(), ()> {
        self.put_report(&JAVA_TLS_COMPARISON, run, comparison.encode().ok_or(())?)
    }

    fn read_java_tls_workload_comparison(&self, run: &RunId) -> Result<Option<JavaComparison>, ()> {
        self.read_report(&JAVA_TLS_COMPARISON, run, JavaComparison::decode_stored)
    }

    fn list_java_tls_workload_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<java_store::Page, ()> {
        java_store::Page::from_window(self.report_window(
            &JAVA_TLS_COMPARISON,
            after,
            java_store::PAGE_SIZE,
            JavaComparison::stored_summary,
        )?)
        .ok_or(())
    }
}
