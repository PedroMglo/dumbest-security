use super::paint::Paint;
use ds_desktop::{
    show_file_object_history, show_format_reconciliation, show_occurrence_format_review,
    CatalogTriage, Explorer, IdentityComparison, IdentityOccurrence, KubernetesComparison,
};
use ds_domain::{
    formats::{FormatSnapshot, MAX_SNAPSHOT_BYTES as MAX_FORMAT_SNAPSHOT_BYTES},
    graph::{decode, ValidationMode},
    identity_lineage::snapshot::{
        self as identity_snapshot,
        comparison::{self, ComparisonSnapshot},
        IdentitySnapshot,
    },
    scan_lineage::{self, ScanLineage},
    snapshot::{Snapshot, DOMAIN, MAX_BYTES},
};
use ds_isolation::DesktopGuard;
use ds_sdk::ssh_configuration::{comparison::ComparisonKind, Kind as SshConfigurationKind};
use egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, ViewportId};
use std::{
    num::NonZeroU32,
    os::{fd::IntoRawFd, unix::net::UnixStream},
    path::PathBuf,
    rc::Rc,
    time::Instant,
};
use winit::{
    application::ApplicationHandler,
    dpi::LogicalSize,
    event::{ElementState, MouseButton, MouseScrollDelta, StartCause, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    keyboard::Key as NativeKey,
    window::{Window, WindowId},
};

pub fn run() -> Option<()> {
    enum Input {
        Demo,
        Scan,
        Identity,
        IdentityComparison,
        CaptureComparison,
        CaptureFormatImpact,
        CaptureImpactSet,
        CaptureCoverage,
        SymlinkProfiles,
        PartitionSummary,
        PartitionCredentialSurvey,
        PartitionLocationComparison,
        PartitionReadGaps,
        PartitionReview,
        PartitionReadinessSummary,
        CaptureImpactComparison,
        IdentityOccurrence,
        IdentityOccurrenceComparison,
        IdentityAssetHistory,
        IdentityJournal,
        IdentityAssetTimeline,
        Triage,
        FileObjectHistory,
        TlsKeyFileHistory,
        MoveReview,
        OccurrenceFormatReview,
        OccurrenceFormatHistory,
        PairedOccurrenceFormats,
        FormatReconciliation,
        Kubernetes,
        KubernetesComparison,
        Formats,
        FormatLineage,
        NpmWorkloadReview,
        KubeconfigWorkloadReview,
        MavenWorkloadReview,
        PipTlsWorkloadReview,
        AwsProfileWorkloadReview,
        GradleWorkloadReview,
        CargoRegistryWorkloadReview,
        GitCredentialWorkloadReview,
        OpenVpnWorkloadReview,
        NetworkManagerWorkloadReview,

        ComposeWorkloadReview,
        AnsibleVaultWorkloadReview,
        SshConfigWorkloadReview,
        ApacheAuthWorkloadReview,
        GoogleExternalAccountWorkloadReview,
        SystemdWorkloadReview,
        SystemdCertificateReview,
        NginxTlsCertificateReview,
        NginxTrustBundleReview,
        NginxCrlReview,
        ApacheCrlReview,
        NginxProxyTlsWorkloadReview,
        NginxTlsCertificateComparison,
        PipTlsWorkloadComparison,
        GradleWorkloadComparison,
        CargoRegistryWorkloadComparison,
        GoogleExternalAccountWorkloadComparison,
        FormatComparison,
        SystemdComparison,
        ComposeComparison,
        NetworkManagerComparison,
        Lineage,
        CaptureLineage,
        CaptureLineageComparison,
        AwsProfileComparison,
        Reuse,
        ReuseReview,
        OpenPgp,
        GnuPgKeyrings,
        GnuPgKeyringComparison,
        GnuPgOwnertrust,
        GnuPgOwnertrustComparison,
        OpenPgpWorkloadReview,
        OpenPgpWorkloadComparison,
        Ssh,
        SshWorkloadReview,
        SshConfiguration(SshConfigurationKind),
        SshConfigurationComparison(ComparisonKind),
        X509,
        X509Revocation,
        X509RevocationComparison,
        X509Comparison,
        X509RequestComparison,
        X509WorkloadReview { expiry: bool },
        X509BundleExpiry,
        PostgresTlsCertificateReview,
        ApacheTlsCertificateReview,
        ApacheTlsCertificateComparison,
        PostgresClientCertificateComparison,
        JavaTlsWorkloadReview,
        JavaTlsWorkloadComparison,
        X509WorkloadComparison,
        Keepass,
        KeepassWorkloadReview,
        KeepassWorkloadComparison,
        KeepassComparison,
    }
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let input = match args.as_slice() {
        [arg] if arg == "--snapshot" => Input::Scan,
        [arg] if arg == "--identity-snapshot" => Input::Identity,
        [arg] if arg == "--identity-comparison-snapshot" => Input::IdentityComparison,
        [arg] if arg == "--capture-comparison" => Input::CaptureComparison,
        [arg] if arg == "--capture-format-impact" => Input::CaptureFormatImpact,
        [arg] if arg == "--capture-format-impact-set" => Input::CaptureImpactSet,
        [arg] if arg == "--capture-format-coverage" => Input::CaptureCoverage,
        [arg] if arg == "--symlink-profiles" => Input::SymlinkProfiles,
        [arg] if arg == "--partition-summary" => Input::PartitionSummary,
        [arg] if arg == "--partition-read-gaps" => Input::PartitionReadGaps,
        [arg] if arg == "--partition-review" => Input::PartitionReview,
        [arg] if arg == "--partition-readiness-summary" => Input::PartitionReadinessSummary,
        [arg] if arg == "--partition-credential-survey" => Input::PartitionCredentialSurvey,
        [arg] if arg == "--partition-location-comparison" => Input::PartitionLocationComparison,
        [arg] if arg == "--capture-format-impact-comparison" => Input::CaptureImpactComparison,
        [arg] if arg == "--identity-occurrence-snapshot" => Input::IdentityOccurrence,
        [arg] if arg == "--identity-occurrence-comparison" => Input::IdentityOccurrenceComparison,
        [arg] if arg == "--identity-asset-history" => Input::IdentityAssetHistory,
        [arg] if arg == "--identity-journal" => Input::IdentityJournal,
        [arg] if arg == "--identity-asset-timeline" => Input::IdentityAssetTimeline,
        [arg] if arg == "--triage-snapshot" => Input::Triage,
        [arg] if arg == "--file-object-history" => Input::FileObjectHistory,
        [arg] if arg == "--tls-key-file-history" => Input::TlsKeyFileHistory,
        [arg] if arg == "--move-review" => Input::MoveReview,
        [arg] if arg == "--occurrence-format-review" => Input::OccurrenceFormatReview,
        [arg] if arg == "--occurrence-format-history" => Input::OccurrenceFormatHistory,
        [arg] if arg == "--occurrence-format-comparison" => Input::PairedOccurrenceFormats,
        [arg] if arg == "--reconcile-formats" => Input::FormatReconciliation,
        [arg] if arg == "--kubernetes-snapshot" => Input::Kubernetes,
        [arg] if arg == "--kubernetes-comparison" => Input::KubernetesComparison,
        [arg] if arg == "--format-snapshot" => Input::Formats,
        [arg] if arg == "--format-lineage" => Input::FormatLineage,
        [arg] if arg == "--npm-workload-review" => Input::NpmWorkloadReview,
        [arg] if arg == "--kubeconfig-workload-review" => Input::KubeconfigWorkloadReview,
        [arg] if arg == "--maven-workload-review" => Input::MavenWorkloadReview,
        [arg] if arg == "--pip-tls-workload-review" => Input::PipTlsWorkloadReview,
        [arg] if arg == "--aws-profile-workload-review" => Input::AwsProfileWorkloadReview,
        [arg] if arg == "--gradle-workload-review" => Input::GradleWorkloadReview,
        [arg] if arg == "--cargo-registry-workload-review" => Input::CargoRegistryWorkloadReview,
        [arg] if arg == "--git-credential-workload-review" => Input::GitCredentialWorkloadReview,
        [arg] if arg == "--openvpn-workload-review" => Input::OpenVpnWorkloadReview,
        [arg] if arg == "--networkmanager-workload-review" => Input::NetworkManagerWorkloadReview,

        [arg] if arg == "--compose-workload-review" => Input::ComposeWorkloadReview,
        [arg] if arg == "--ansible-vault-workload-review" => Input::AnsibleVaultWorkloadReview,
        [arg] if arg == "--ssh-config-workload-review" => Input::SshConfigWorkloadReview,
        [arg] if arg == "--apache-auth-workload-review" => Input::ApacheAuthWorkloadReview,
        [arg] if arg == "--google-external-account-workload-review" => {
            Input::GoogleExternalAccountWorkloadReview
        }
        [arg] if arg == "--systemd-workload-review" => Input::SystemdWorkloadReview,
        [arg] if arg == "--systemd-certificate-review" => Input::SystemdCertificateReview,
        [arg] if arg == "--nginx-tls-certificate-review" => Input::NginxTlsCertificateReview,
        [arg] if arg == "--nginx-trust-bundle-review" => Input::NginxTrustBundleReview,
        [arg] if arg == "--nginx-crl-review" => Input::NginxCrlReview,
        [arg] if arg == "--apache-crl-review" => Input::ApacheCrlReview,
        [arg] if arg == "--nginx-proxy-tls-workload-review" => Input::NginxProxyTlsWorkloadReview,
        [arg] if arg == "--nginx-tls-certificate-comparison" => {
            Input::NginxTlsCertificateComparison
        }
        [arg] if arg == "--pip-tls-workload-comparison" => Input::PipTlsWorkloadComparison,
        [arg] if arg == "--gradle-workload-comparison" => Input::GradleWorkloadComparison,
        [arg] if arg == "--cargo-registry-workload-comparison" => {
            Input::CargoRegistryWorkloadComparison
        }
        [arg] if arg == "--google-external-account-workload-comparison" => {
            Input::GoogleExternalAccountWorkloadComparison
        }
        [arg] if arg == "--format-comparison" => Input::FormatComparison,
        [arg] if arg == "--systemd-lineage-comparison" => Input::SystemdComparison,
        [arg] if arg == "--compose-lineage-comparison" => Input::ComposeComparison,
        [arg] if arg == "--networkmanager-lineage-comparison" => Input::NetworkManagerComparison,
        [arg] if arg == "--lineage-snapshot" => Input::Lineage,
        [arg] if arg == "--capture-lineage-snapshot" => Input::CaptureLineage,
        [arg] if arg == "--capture-lineage-comparison" => Input::CaptureLineageComparison,
        [arg] if arg == "--aws-profile-comparison" => Input::AwsProfileComparison,
        [arg] if arg == "--reuse-snapshot" => Input::Reuse,
        [arg] if arg == "--reuse-review" => Input::ReuseReview,
        [arg] if arg == "--openpgp-snapshot" => Input::OpenPgp,
        [arg] if arg == "--gnupg-keyring-review" => Input::GnuPgKeyrings,
        [arg] if arg == "--gnupg-keyring-comparison" => Input::GnuPgKeyringComparison,
        [arg] if arg == "--gnupg-ownertrust" => Input::GnuPgOwnertrust,
        [arg] if arg == "--gnupg-ownertrust-comparison" => Input::GnuPgOwnertrustComparison,
        [arg] if arg == "--openpgp-workload-review" => Input::OpenPgpWorkloadReview,
        [arg] if arg == "--openpgp-workload-comparison" => Input::OpenPgpWorkloadComparison,
        [arg] if arg == "--ssh-snapshot" => Input::Ssh,
        [arg] if arg == "--ssh-workload-review" => Input::SshWorkloadReview,
        [arg] if arg == "--ssh-config-known-hosts" => {
            Input::SshConfiguration(SshConfigurationKind::KnownHosts)
        }
        [arg] if arg == "--ssh-config-certificates" => {
            Input::SshConfiguration(SshConfigurationKind::Certificates)
        }
        [arg] if arg == "--ssh-config-authorized-keys" => {
            Input::SshConfiguration(SshConfigurationKind::AuthorizedKeys)
        }
        [arg] if arg == "--ssh-config-server-key-policy" => {
            Input::SshConfiguration(SshConfigurationKind::ServerKeyPolicy)
        }
        [arg] if arg == "--ssh-config-known-hosts-comparison" => {
            Input::SshConfigurationComparison(ComparisonKind::KnownHosts)
        }
        [arg] if arg == "--ssh-config-authorized-keys-comparison" => {
            Input::SshConfigurationComparison(ComparisonKind::AuthorizedKeys)
        }
        [arg] if arg == "--x509-snapshot" => Input::X509,
        [arg] if arg == "--x509-revocation" => Input::X509Revocation,
        [arg] if arg == "--x509-revocation-comparison" => Input::X509RevocationComparison,
        [arg] if arg == "--x509-comparison" => Input::X509Comparison,
        [arg] if arg == "--x509-request-comparison" => Input::X509RequestComparison,
        [arg] if arg == "--x509-workload-review" => Input::X509WorkloadReview { expiry: false },
        [arg, flag] if arg == "--x509-workload-review" && flag == "--expiry" => {
            Input::X509WorkloadReview { expiry: true }
        }
        [arg] if arg == "--x509-bundle-expiry" => Input::X509BundleExpiry,
        [arg] if arg == "--postgres-tls-certificate-review" => Input::PostgresTlsCertificateReview,
        [arg] if arg == "--apache-tls-certificate-review" => Input::ApacheTlsCertificateReview,
        [arg] if arg == "--apache-tls-certificate-comparison" => {
            Input::ApacheTlsCertificateComparison
        }
        [arg] if arg == "--postgres-client-certificate-comparison" => {
            Input::PostgresClientCertificateComparison
        }
        [arg] if arg == "--java-tls-workload-review" => Input::JavaTlsWorkloadReview,
        [arg] if arg == "--java-tls-workload-comparison" => Input::JavaTlsWorkloadComparison,
        [arg] if arg == "--x509-workload-comparison" => Input::X509WorkloadComparison,
        [arg] if arg == "--keepass-snapshot" => Input::Keepass,
        [arg] if arg == "--keepass-workload-review" => Input::KeepassWorkloadReview,
        [arg] if arg == "--keepass-workload-comparison" => Input::KeepassWorkloadComparison,
        [arg] if arg == "--keepass-comparison" => Input::KeepassComparison,
        [] => Input::Demo,
        [arg] if arg == "--demo" => Input::Demo,
        [arg] if arg == "--help" => {
            println!("dumbest-security-desktop [--demo | --snapshot | --identity-snapshot | --identity-comparison-snapshot | --capture-comparison | --identity-occurrence-snapshot | --identity-occurrence-comparison | --identity-asset-history | --identity-journal | --identity-asset-timeline | --triage-snapshot | --file-object-history | --tls-key-file-history | --move-review | --occurrence-format-review | --occurrence-format-history | --occurrence-format-comparison | --capture-format-impact | --capture-format-impact-set | --capture-format-coverage | --symlink-profiles | --partition-summary | --partition-read-gaps | --partition-credential-survey | --capture-format-impact-comparison | --reconcile-formats | --kubernetes-snapshot | --kubernetes-comparison | --format-snapshot | --format-lineage | --npm-workload-review | --kubeconfig-workload-review | --maven-workload-review | --pip-tls-workload-review | --aws-profile-workload-review | --gradle-workload-review | --cargo-registry-workload-review | --git-credential-workload-review | --ansible-vault-workload-review | --ssh-config-workload-review | --apache-auth-workload-review | --google-external-account-workload-review | --systemd-workload-review | --systemd-certificate-review | --nginx-proxy-tls-workload-review | --nginx-tls-certificate-review | --nginx-trust-bundle-review | --nginx-crl-review | --apache-crl-review | --nginx-tls-certificate-comparison | --pip-tls-workload-comparison | --gradle-workload-comparison | --cargo-registry-workload-comparison | --google-external-account-workload-comparison | --format-comparison | --systemd-lineage-comparison | --compose-lineage-comparison | --lineage-snapshot | --capture-lineage-snapshot | --capture-lineage-comparison | --aws-profile-comparison | --reuse-snapshot | --reuse-review | --openpgp-snapshot | --gnupg-keyring-review | --gnupg-keyring-comparison | --gnupg-ownertrust | --gnupg-ownertrust-comparison | --openpgp-workload-review | --openpgp-workload-comparison | --ssh-snapshot | --ssh-workload-review | --ssh-config-known-hosts | --ssh-config-certificates | --ssh-config-authorized-keys | --ssh-config-server-key-policy | --ssh-config-known-hosts-comparison | --ssh-config-authorized-keys-comparison | --x509-snapshot | --x509-revocation | --x509-revocation-comparison | --x509-comparison | --x509-request-comparison | --x509-workload-review [--expiry] | --x509-bundle-expiry | --postgres-tls-certificate-review | --apache-tls-certificate-review | --apache-tls-certificate-comparison | --postgres-client-certificate-comparison | --java-tls-workload-review | --java-tls-workload-comparison | --x509-workload-comparison | --keepass-snapshot | --keepass-workload-review | --keepass-workload-comparison | --keepass-comparison]\nSnapshot modes read metadata from an anonymous stdin pipe. --x509-bundle-expiry accepts newline-delimited review pages. --file-object-history and --triage-snapshot accept local catalog metadata as well as synthetic pages.");
            println!("--partition-location-comparison reads the aggregate report from compare-partition-captures.");
            println!("--partition-review reads a saved metadata page from capture-partitions.");
            println!(
                "--partition-readiness-summary reads the whole saved plan's readiness summary."
            );
            println!("--openvpn-workload-review opens a recorded OpenVPN workload review.");
            println!(
                "--networkmanager-workload-review opens a recorded NetworkManager workload review."
            );

            println!("--compose-workload-review opens a recorded Compose workload review.");
            println!(
                "--networkmanager-lineage-comparison opens a NetworkManager reference comparison."
            );
            return Some(());
        }
        _ => return None,
    };
    let runtime = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR")?);
    let socket = std::env::var("WAYLAND_DISPLAY").ok()?;
    let (mut guard, stream) =
        DesktopGuard::connect(&runtime, &socket, !matches!(input, Input::Demo)).ok()?;
    let mut format_snapshot = None;
    let mut format_lineage = None;
    let mut ssh_comparison = None;
    let mut ssh_sources = Vec::new();
    let mut ssh_certificates = None;
    let mut openpgp_comparison = None;
    let mut openpgp_sources = Vec::new();
    let mut identity_context = None;
    let mut identity_local = false;
    let mut identity_formats = None;
    let mut verified_formats = None;
    let mut kubernetes_findings = None;
    let mut x509_comparison = None;
    let mut certificate_sources = None;
    let mut pkcs12_coverage = None;
    let mut java_tls_stores = None;
    let (graph, mode) = match input {
        Input::Scan => {
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            (
                Snapshot::decode(&bytes)?.graph().ok()?,
                ValidationMode::Catalog,
            )
        }
        Input::Identity => {
            let bytes = guard.read_snapshot(identity_snapshot::MAX_BYTES)?;
            let page = IdentitySnapshot::decode_page(&bytes)?;
            identity_local = page.graph.mode() == ValidationMode::Catalog;
            identity_context = Some(page.context);
            identity_formats = page.formats;
            verified_formats = page.verified_formats;
            let mode = page.graph.mode();
            (page.graph, mode)
        }
        Input::IdentityComparison => {
            let bytes = guard.read_snapshot(comparison::MAX_BYTES)?;
            let snapshot = ComparisonSnapshot::decode(&bytes)?;
            let mut view = IdentityComparison::from_snapshot(snapshot)?;
            return run_window(stream, |ctx| view.show_window(ctx));
        }
        Input::CaptureComparison => {
            use ds_sdk::capture_comparison::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_capture_comparison(ctx, &page)
            });
        }
        Input::IdentityOccurrence => {
            use ds_sdk::occurrence_snapshot::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let view = IdentityOccurrence::new(Snapshot::decode(&bytes)?);
            return run_window(stream, |ctx| view.show_window(ctx));
        }
        Input::IdentityOccurrenceComparison => {
            use ds_sdk::occurrence_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let view = IdentityOccurrence::from_comparison(Comparison::decode(&bytes)?);
            return run_window(stream, |ctx| view.show_window(ctx));
        }
        Input::IdentityAssetHistory => {
            use ds_sdk::identity_asset_history::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_identity_asset_history(ctx, &page)
            });
        }
        Input::IdentityJournal => {
            use ds_sdk::identity_journal::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| ds_desktop::show_identity_journal(ctx, &page));
        }
        Input::IdentityAssetTimeline => {
            use ds_sdk::identity_asset_timeline::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_identity_asset_timeline(ctx, &page)
            });
        }
        Input::Triage => {
            use ds_domain::triage::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let (page, synthetic) = Page::decode_snapshot(&bytes)?;
            let mut view = CatalogTriage::from_snapshot(page, synthetic);
            return run_window(stream, |ctx| view.show_window(ctx));
        }
        Input::FileObjectHistory => {
            use ds_sdk::file_object_history::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let (page, _) = Page::decode_snapshot(&bytes)?;
            return run_window(stream, |ctx| show_file_object_history(ctx, &page));
        }
        Input::TlsKeyFileHistory => {
            use ds_sdk::tls_key_history::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_tls_key_file_history(ctx, &snapshot)
            });
        }
        Input::MoveReview => {
            use ds_sdk::move_review::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            return run_window(stream, |ctx| ds_desktop::show_move_review(ctx, &review));
        }
        Input::FormatReconciliation => {
            use ds_sdk::format_reconciliation::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| show_format_reconciliation(ctx, &page));
        }
        Input::OccurrenceFormatReview => {
            use ds_sdk::occurrence_review::{Page, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| show_occurrence_format_review(ctx, &page));
        }
        Input::OccurrenceFormatHistory => {
            use ds_sdk::occurrence_review::transfer::history::{Page, MAX_PAGE_BYTES};
            let bytes = guard.read_snapshot(MAX_PAGE_BYTES)?;
            let page = Page::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_occurrence_format_history(ctx, &page)
            });
        }
        Input::PairedOccurrenceFormats => {
            use ds_sdk::occurrence_review::transfer::paired::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_paired_occurrence_formats(ctx, &report)
            });
        }
        Input::CaptureFormatImpact => {
            use ds_sdk::occurrence_review::capture_impact::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let report = snapshot.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_capture_format_impact(ctx, &report)
            });
        }
        Input::CaptureImpactSet => {
            use ds_sdk::occurrence_review::capture_impact::set::{SnapshotSet, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = SnapshotSet::decode(&bytes)?;
            let mut view = ds_desktop::CaptureFormatImpactSetView::new(&snapshot)?;
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::CaptureCoverage => {
            use ds_sdk::occurrence_review::capture_coverage::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let mut view = ds_desktop::CaptureCoverageView::new(&snapshot);
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::SymlinkProfiles => {
            use ds_sdk::symlink_profiles::{Report, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let report = Report::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_symlink_profiles(ctx, &report)
            });
        }
        Input::PartitionSummary => {
            use ds_sdk::partition_summary::{TreeSummary, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let report = TreeSummary::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_partition_summary(ctx, &report)
            });
        }
        Input::PartitionReadGaps => {
            use ds_sdk::occurrence_review::partition_read_gaps::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let mut view = ds_desktop::PartitionReadGapsView::new(&snapshot);
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::PartitionReview => {
            use ds_sdk::partition_review::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let mut view = ds_desktop::PartitionReviewView::new(&snapshot);
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::PartitionReadinessSummary => {
            use ds_sdk::partition_review::readiness_summary::{Summary, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let summary = Summary::decode(&bytes)?;
            let mut view = ds_desktop::PartitionReadinessSummaryView::new(&summary);
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::PartitionCredentialSurvey => {
            use ds_sdk::occurrence_review::partition_credential_survey::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let mut view = ds_desktop::PartitionCredentialSurveyView::new(&snapshot);
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::PartitionLocationComparison => {
            use ds_sdk::location_comparison::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            return run_window(stream, |ctx| {
                ds_desktop::show_partition_location_comparison(ctx, &snapshot)
            });
        }
        Input::CaptureImpactComparison => {
            use ds_sdk::occurrence_review::capture_impact::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_capture_impact_comparison(ctx, &report)
            });
        }
        Input::Kubernetes => {
            use ds_domain::kubernetes::{Snapshot, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let snapshot = Snapshot::decode(&bytes)?;
            let inspection = ds_sdk::kubernetes::inspect(&snapshot)?;
            kubernetes_findings = Some(inspection.findings);
            (inspection.graph, ValidationMode::Synthetic)
        }
        Input::KubernetesComparison => {
            use ds_domain::kubernetes::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let [earlier, later] = comparison.endpoints();
            let earlier = ds_sdk::kubernetes::inspect(earlier)?;
            let later = ds_sdk::kubernetes::inspect(later)?;
            let mode = ValidationMode::Synthetic;
            let before_session =
                ds_sdk::Session::bind_desktop(&guard, &earlier.graph, DOMAIN, mode)?;
            let after_session = ds_sdk::Session::bind_desktop(&guard, &later.graph, DOMAIN, mode)?;
            let report = ds_sdk::kubernetes::comparison::compare(&comparison)?;
            let mut view = KubernetesComparison::new(
                report,
                [
                    Explorer::new(before_session).with_kubernetes(earlier.findings),
                    Explorer::new(after_session).with_kubernetes(later.findings),
                ],
            );
            return run_window(stream, |ctx| view.show_window(ctx));
        }
        Input::Formats => {
            let bytes = guard.read_snapshot(MAX_FORMAT_SNAPSHOT_BYTES)?;
            let snapshot = FormatSnapshot::decode(&bytes)?;
            let graph = snapshot.graph().ok()?;
            format_snapshot = Some(snapshot);
            (graph, ValidationMode::Synthetic)
        }
        Input::FormatLineage => {
            use ds_domain::formats::lineage::{FormatLineage, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let lineage = FormatLineage::decode(&bytes)?;
            let graph = lineage.graph().ok()?;
            format_lineage = Some(lineage);
            (graph, ValidationMode::Synthetic)
        }
        Input::FormatComparison => {
            use ds_domain::formats::comparison::MAX_BYTES;
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let pair = ds_sdk::FormatComparisonSnapshot::decode(&bytes)?;
            let view = pair.view();
            return run_window(stream, |ctx| ds_desktop::show_format_comparison(ctx, &view));
        }
        Input::SystemdComparison => {
            use ds_sdk::systemd_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let pair = Comparison::decode(&bytes)?;
            let report = pair.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_systemd_comparison(ctx, &report)
            });
        }
        Input::ComposeComparison => {
            use ds_sdk::compose_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let pair = Comparison::decode(&bytes)?;
            let report = pair.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_compose_comparison(ctx, &report)
            });
        }
        Input::NetworkManagerComparison => {
            use ds_sdk::networkmanager_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let pair = Comparison::decode(&bytes)?;
            let report = pair.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_networkmanager_comparison(ctx, &report)
            });
        }
        Input::Lineage => {
            let bytes = guard.read_snapshot(scan_lineage::MAX_BYTES)?;
            (
                ScanLineage::decode(&bytes)?.graph().ok()?,
                ValidationMode::Synthetic,
            )
        }
        Input::CaptureLineage => {
            use ds_sdk::capture_lineage::{CaptureLineage, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let (capture, graph) = CaptureLineage::decode_with_graph(&bytes)?;
            let session = ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, graph.mode())?;
            let mut explorer = Explorer::new(session).with_capture_lineage(capture.source());
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::CaptureLineageComparison => {
            use ds_sdk::capture_lineage::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session = ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, graph.mode())?;
            let mut explorer =
                Explorer::new(session).with_capture_lineage_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::AwsProfileComparison => {
            use ds_sdk::aws_profiles::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session = ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, graph.mode())?;
            let mut explorer =
                Explorer::new(session).with_aws_profile_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::Reuse => {
            use ds_domain::credential_reuse::{ReuseSnapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = ReuseSnapshot::decode(&bytes)?;
            if let Some(report) = snapshot.recorded_report() {
                return run_window(stream, |ctx| ds_desktop::show_recorded_reuse(ctx, &report));
            }
            (snapshot.graph()?, ValidationMode::Synthetic)
        }
        Input::ReuseReview => {
            use ds_sdk::reuse_review::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let mut view = ds_desktop::ReuseReview::new(Review::decode(&bytes)?);
            return run_window(stream, move |ctx| view.show_window(ctx));
        }
        Input::OpenPgp => {
            use ds_domain::openpgp::{OpenPgpSnapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = OpenPgpSnapshot::decode(&bytes)?;
            openpgp_comparison = snapshot.comparison();
            if let Some(pair) = snapshot.recorded_pair_inventory() {
                openpgp_sources.extend([pair.earlier, pair.later]);
            } else {
                openpgp_sources.extend(snapshot.recorded_inventory());
            }
            (snapshot.graph()?, ValidationMode::Synthetic)
        }
        Input::GnuPgKeyrings => {
            use ds_sdk::gnupg_keyrings::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_gnupg_keyrings(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GnuPgOwnertrust => {
            use ds_sdk::gnupg_keyrings::ownertrust::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_gnupg_ownertrust(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GnuPgOwnertrustComparison => {
            use ds_sdk::gnupg_keyrings::ownertrust::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_gnupg_ownertrust_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GnuPgKeyringComparison => {
            use ds_sdk::gnupg_keyrings::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_gnupg_keyring_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::OpenPgpWorkloadReview => {
            use ds_sdk::openpgp_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.key_graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_openpgp_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::OpenPgpWorkloadComparison => {
            use ds_sdk::openpgp_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.key_graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_openpgp_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::Ssh => {
            use ds_domain::ssh::{InputKind, SshSnapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = SshSnapshot::decode(&bytes)?;
            ssh_comparison = snapshot.comparison();
            ssh_sources.extend(snapshot.sources().cloned());
            if snapshot.input_kind() == InputKind::Certificates {
                ssh_certificates = Some(snapshot.inventory()?.entries);
            }
            (snapshot.graph()?, ValidationMode::Synthetic)
        }
        Input::SshWorkloadReview => {
            use ds_sdk::ssh_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.key_graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_ssh_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::SshConfiguration(kind) => {
            use ds_sdk::ssh_configuration::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode_for(kind, &bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_ssh_configuration(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::SshConfigurationComparison(kind) => {
            use ds_sdk::ssh_configuration::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode_for(kind, &bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_ssh_configuration_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NpmWorkloadReview => {
            use ds_sdk::npm_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_npm_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::KubeconfigWorkloadReview => {
            use ds_sdk::kubeconfig_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_kubeconfig_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::MavenWorkloadReview => {
            use ds_sdk::maven_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_maven_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::PipTlsWorkloadReview => {
            use ds_sdk::pip_tls_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_pip_tls_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::AwsProfileWorkloadReview => {
            use ds_sdk::aws_profile_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_aws_profile_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GradleWorkloadReview => {
            use ds_sdk::gradle_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_gradle_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::CargoRegistryWorkloadReview => {
            use ds_sdk::cargo_registry_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_cargo_registry_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GitCredentialWorkloadReview => {
            use ds_sdk::git_credential_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_git_credential_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::OpenVpnWorkloadReview => {
            use ds_sdk::openvpn_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_openvpn_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NetworkManagerWorkloadReview => {
            use ds_sdk::networkmanager_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_networkmanager_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }

        Input::ComposeWorkloadReview => {
            use ds_sdk::compose_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_compose_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::AnsibleVaultWorkloadReview => {
            use ds_sdk::ansible_vault_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_ansible_vault_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::SshConfigWorkloadReview => {
            use ds_sdk::ssh_config_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_ssh_config_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::ApacheAuthWorkloadReview => {
            use ds_sdk::apache_auth_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_apache_auth_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GoogleExternalAccountWorkloadReview => {
            use ds_sdk::google_external_account_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_google_external_account_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::SystemdWorkloadReview => {
            use ds_sdk::systemd_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_systemd_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::SystemdCertificateReview => {
            use ds_sdk::systemd_certificates::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_systemd_certificate_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NginxProxyTlsWorkloadReview => {
            use ds_sdk::nginx_proxy_tls_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_nginx_proxy_tls_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NginxTlsCertificateReview => {
            use ds_sdk::nginx_tls_certificates::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_nginx_tls_certificate_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NginxTrustBundleReview => {
            use ds_sdk::nginx_tls_certificates::{trust_bundle::Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_nginx_trust_bundle_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NginxCrlReview => {
            use ds_sdk::nginx_tls_certificates::{revocation::Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_nginx_crl_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::ApacheCrlReview => {
            use ds_sdk::apache_tls_certificates::revocation::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_apache_crl_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::NginxTlsCertificateComparison => {
            use ds_sdk::nginx_tls_certificates::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_nginx_tls_certificate_comparison(ctx, &report)
            });
        }
        Input::PipTlsWorkloadComparison => {
            use ds_sdk::pip_tls_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_pip_tls_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GradleWorkloadComparison => {
            use ds_sdk::gradle_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_gradle_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::CargoRegistryWorkloadComparison => {
            use ds_sdk::cargo_registry_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_cargo_registry_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::GoogleExternalAccountWorkloadComparison => {
            use ds_sdk::google_external_account_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_google_external_account_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::X509 => {
            use ds_domain::x509::{X509Snapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = X509Snapshot::decode(&bytes)?;
            certificate_sources = snapshot.recorded_sources().cloned();
            pkcs12_coverage = snapshot.pkcs12_coverage().cloned();
            java_tls_stores = snapshot.java_tls_stores().cloned();
            (snapshot.graph()?, ValidationMode::Synthetic)
        }
        Input::X509Revocation => {
            use ds_domain::x509::{X509Snapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            let snapshot = X509Snapshot::decode(&bytes)?;
            let report = snapshot.revocation_report()?;
            return run_window(stream, |ctx| ds_desktop::show_x509_revocation(ctx, &report));
        }
        Input::X509RevocationComparison => {
            use ds_sdk::x509_revocation_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_x509_revocation_comparison(ctx, &report)
            });
        }
        Input::X509Comparison => {
            use ds_sdk::x509_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            x509_comparison = Some(comparison);
            (graph, ValidationMode::Synthetic)
        }
        Input::X509RequestComparison => {
            use ds_sdk::x509_request_comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session).with_x509_request_comparison(&comparison);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::X509WorkloadReview { expiry } => {
            use ds_domain::x509::workloads::{Review, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let reports = review.report()?.recorded_crl_checks;
            let mut explorer = Explorer::new(session)
                .with_certificate_sources(review.sources()?.clone())
                .with_pkcs12_coverage(review.pkcs12_coverage().cloned())
                .with_certificate_revocation_lists(reports)
                .with_certificate_expiry(&review)?;
            if expiry {
                explorer.set_view(ds_desktop::View::CertificateExpiry);
            }
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::X509BundleExpiry => {
            use ds_sdk::x509_workloads::expiry::bundle::{Bundle, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let bundle = Bundle::from_records(&bytes)?;
            let mut view = ds_desktop::BundleExpiry::new(&bundle)?;
            return run_window(stream, |ctx| view.show(ctx));
        }
        Input::PostgresTlsCertificateReview => {
            use ds_sdk::postgres_tls_certificates::{Review, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_certificate_sources(review.sources()?.clone())
                .with_postgres_tls_certificate(review.summary()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::PostgresClientCertificateComparison => {
            use ds_sdk::postgres_tls_certificates::comparison::{Comparison, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_postgres_client_certificate_comparison(ctx, &report)
            });
        }
        Input::ApacheTlsCertificateReview => {
            use ds_sdk::apache_tls_certificates::{Review, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_certificate_sources(review.sources()?.clone())
                .with_apache_tls_certificate(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::ApacheTlsCertificateComparison => {
            use ds_sdk::apache_tls_certificates::comparison::{Comparison, MAX_BYTES};

            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_apache_tls_certificate_comparison(ctx, &report)
            });
        }
        Input::JavaTlsWorkloadReview => {
            use ds_sdk::java_tls_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer = Explorer::new(session)
                .with_certificate_sources(review.inventory().recorded_sources()?.clone())
                .with_pkcs12_coverage(review.inventory().pkcs12_coverage().cloned())
                .with_java_tls_stores(review.inventory().java_tls_stores()?.clone())
                .with_java_tls_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::JavaTlsWorkloadComparison => {
            use ds_sdk::java_tls_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_java_tls_workload_comparison(ctx, &report)
            });
        }
        Input::X509WorkloadComparison => {
            use ds_domain::x509::workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let report = comparison.report()?;
            return run_window(stream, |ctx| {
                ds_desktop::show_x509_workload_comparison(ctx, &report)
            });
        }
        Input::Keepass => {
            use ds_domain::keepass::{KeepassSnapshot, MAX_SNAPSHOT_BYTES};
            let bytes = guard.read_snapshot(MAX_SNAPSHOT_BYTES)?;
            (
                KeepassSnapshot::decode(&bytes)?.graph()?,
                ValidationMode::Synthetic,
            )
        }
        Input::KeepassWorkloadReview => {
            use ds_sdk::keepass_workloads::{Review, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let review = Review::decode(&bytes)?;
            let graph = review.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_keepass_workload_review(review.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::KeepassComparison => {
            use ds_domain::keepass::{KeepassComparison, MAX_COMPARISON_BYTES};
            let bytes = guard.read_snapshot(MAX_COMPARISON_BYTES)?;
            (
                KeepassComparison::decode(&bytes)?.graph()?,
                ValidationMode::Synthetic,
            )
        }
        Input::KeepassWorkloadComparison => {
            use ds_sdk::keepass_workloads::comparison::{Comparison, MAX_BYTES};
            let bytes = guard.read_snapshot(MAX_BYTES)?;
            let comparison = Comparison::decode(&bytes)?;
            let graph = comparison.graph()?;
            let session =
                ds_sdk::Session::bind_desktop(&guard, &graph, DOMAIN, ValidationMode::Synthetic)?;
            let mut explorer =
                Explorer::new(session).with_keepass_workload_comparison(comparison.report()?);
            return run_window(stream, |ctx| explorer.show_window(ctx));
        }
        Input::Demo => {
            let mode = ValidationMode::Synthetic;
            (
                decode(
                    include_bytes!("../../../../fixtures/graph-v1.json"),
                    DOMAIN,
                    mode,
                )
                .ok()?,
                mode,
            )
        }
    };
    let domain = if identity_local {
        identity_snapshot::LOCAL_DOMAIN
    } else {
        DOMAIN
    };
    let mut view = ds_sdk::Session::bind_desktop(&guard, &graph, domain, mode)?
        .with_ssh_comparison(ssh_comparison);
    if let Some(snapshot) = format_snapshot.as_ref() {
        view = view.with_format_snapshot(snapshot);
    }
    let explorer = Explorer::new(view).with_openpgp_comparison(openpgp_comparison);
    let explorer = match format_lineage {
        Some(lineage) => explorer.with_format_lineage(lineage),
        None => explorer,
    };
    let explorer = match x509_comparison.as_ref() {
        Some(comparison) => explorer.with_x509_comparison(comparison.view()),
        None => explorer,
    };
    let explorer = match certificate_sources {
        Some(sources) => explorer.with_certificate_sources(sources),
        None => explorer,
    };
    let explorer = match java_tls_stores {
        Some(stores) => explorer.with_java_tls_stores(stores),
        None => explorer,
    };
    let explorer = explorer
        .with_pkcs12_coverage(pkcs12_coverage)
        .with_ssh_capture_files(ssh_sources)
        .with_ssh_certificates(ssh_certificates);
    let explorer = explorer.with_openpgp_capture_files(openpgp_sources);
    let explorer = match identity_context {
        Some(context) => explorer.with_identity_snapshot(context),
        None => explorer,
    };
    let explorer = match identity_formats {
        Some(evidence) => explorer.with_identity_format_evidence(evidence),
        None => explorer,
    };
    let explorer = match verified_formats {
        Some(formats) => explorer.with_verified_formats(formats),
        None => explorer,
    };
    let mut explorer = match kubernetes_findings {
        Some(findings) => explorer.with_kubernetes(findings),
        None => explorer,
    };
    run_window(stream, |ctx| explorer.show_window(ctx))
}

fn run_window(stream: UnixStream, show: impl FnMut(&egui::Context)) -> Option<()> {
    // The pinned stream is the only socket winit can use.
    std::env::set_var("WAYLAND_SOCKET", stream.into_raw_fd().to_string());
    std::env::remove_var("WAYLAND_DEBUG");
    let loop_ = EventLoop::new().ok()?;
    let mut app = App {
        show,
        surface: None,
        context: egui::Context::default(),
        paint: Paint::default(),
        input: RawInput::default(),
        pointer: None,
        start: Instant::now(),
        painted: false,
        failed: false,
    };
    loop_.run_app(&mut app).ok()?;
    (app.painted && !app.failed).then_some(())
}

type WindowSurface = (Rc<Window>, softbuffer::Surface<Rc<Window>, Rc<Window>>);

struct App<F> {
    show: F,
    surface: Option<WindowSurface>,
    context: egui::Context,
    paint: Paint,
    input: RawInput,
    pointer: Option<Pos2>,
    start: Instant,
    painted: bool,
    failed: bool,
}

impl<F: FnMut(&egui::Context)> App<F> {
    fn make_surface(el: &ActiveEventLoop) -> Option<WindowSurface> {
        let window = Rc::new(
            el.create_window(
                Window::default_attributes()
                    .with_title("Dumbest Security — Asset lineage")
                    .with_decorations(false)
                    .with_inner_size(LogicalSize::new(1080., 720.))
                    .with_min_inner_size(LogicalSize::new(650., 450.)),
            )
            .ok()?,
        );
        let context = softbuffer::Context::new(window.clone()).ok()?;
        let surface = softbuffer::Surface::new(&context, window.clone()).ok()?;
        Some((window, surface))
    }

    fn redraw(&mut self, el: &ActiveEventLoop) -> Option<()> {
        let (window, surface) = self.surface.as_mut()?;
        let size = window.inner_size();
        if size.width == 0 || size.height == 0 {
            return Some(());
        }
        if size.width > 4096 || size.height > 4096 {
            return None;
        }
        let scale = window.scale_factor() as f32;
        self.input.screen_rect = Some(Rect::from_min_size(
            Pos2::ZERO,
            egui::vec2(size.width as f32 / scale, size.height as f32 / scale),
        ));
        self.input.time = Some(self.start.elapsed().as_secs_f64());
        self.input
            .viewports
            .get_mut(&ViewportId::ROOT)?
            .native_pixels_per_point = Some(scale);
        let output = self.context.run(self.input.take(), |ctx| (self.show)(ctx));
        let viewport = output.viewport_output.get(&ViewportId::ROOT)?;
        if viewport
            .commands
            .iter()
            .any(|c| matches!(c, egui::ViewportCommand::Close))
        {
            el.exit();
            return Some(());
        }
        let shapes = self
            .context
            .tessellate(output.shapes, output.pixels_per_point);
        surface
            .resize(NonZeroU32::new(size.width)?, NonZeroU32::new(size.height)?)
            .ok()?;
        let mut pixels = surface.buffer_mut().ok()?;
        self.paint.draw(
            &mut pixels,
            [size.width as usize, size.height as usize],
            output.pixels_per_point,
            &shapes,
            output.textures_delta,
        )?;
        window.pre_present_notify();
        pixels.present().ok()?;
        self.painted = true;
        let delay = viewport.repaint_delay;
        if delay.is_zero() {
            window.request_redraw();
        }
        let next = if delay.is_zero() {
            None
        } else {
            Instant::now().checked_add(delay)
        };
        el.set_control_flow(next.map_or(ControlFlow::Wait, ControlFlow::WaitUntil));
        Some(())
    }

    fn keyboard(&mut self, event: winit::event::KeyEvent) {
        let key = match &event.logical_key {
            NativeKey::Character(key) => Key::from_name(key.as_str()),
            NativeKey::Named(key) => Key::from_name(&format!("{key:?}")),
            _ => None,
        };
        let pressed = event.state.is_pressed();
        if let Some(key) = key {
            self.input.events.push(Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: event.repeat,
                modifiers: self.input.modifiers,
            });
        }
        if pressed && !self.input.modifiers.command {
            if let Some(text) = event
                .text
                .filter(|t| !t.is_empty() && !t.chars().any(char::is_control))
            {
                self.input.events.push(Event::Text(text.to_string()));
            }
        }
    }
}

impl<F: FnMut(&egui::Context)> ApplicationHandler for App<F> {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        if self.surface.is_none() {
            self.surface = Self::make_surface(el);
            if let Some((window, _)) = &self.surface {
                window.request_redraw();
            } else {
                self.failed = true;
                el.exit();
            }
        }
    }

    fn new_events(&mut self, _: &ActiveEventLoop, cause: StartCause) {
        if matches!(cause, StartCause::ResumeTimeReached { .. }) {
            if let Some((window, _)) = &self.surface {
                window.request_redraw();
            }
        }
    }

    fn window_event(&mut self, el: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some((window, _)) = &self.surface else {
            return;
        };
        if id != window.id() {
            return;
        }
        let window = window.clone();
        match event {
            WindowEvent::CloseRequested => {
                el.exit();
                return;
            }
            WindowEvent::RedrawRequested => {
                if self.redraw(el).is_none() {
                    self.failed = true;
                    el.exit();
                }
                return;
            }
            WindowEvent::Focused(focused) => {
                self.input.focused = focused;
                self.input.events.push(Event::WindowFocused(focused));
            }
            WindowEvent::ModifiersChanged(event) => {
                let state = event.state();
                self.input.modifiers = Modifiers {
                    ctrl: state.control_key(),
                    command: state.control_key(),
                    shift: state.shift_key(),
                    alt: state.alt_key(),
                    mac_cmd: false,
                };
            }
            WindowEvent::CursorMoved { position, .. } => {
                let p = position.to_logical::<f32>(window.scale_factor());
                let p = egui::pos2(p.x, p.y);
                self.pointer = Some(p);
                self.input.events.push(Event::PointerMoved(p));
            }
            WindowEvent::CursorLeft { .. } => {
                self.pointer = None;
                self.input.events.push(Event::PointerGone);
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let button = match button {
                    MouseButton::Left => PointerButton::Primary,
                    MouseButton::Right => PointerButton::Secondary,
                    MouseButton::Middle => PointerButton::Middle,
                    _ => return,
                };
                if let Some(pos) = self.pointer {
                    self.input.events.push(Event::PointerButton {
                        pos,
                        button,
                        pressed: state == ElementState::Pressed,
                        modifiers: self.input.modifiers,
                    });
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let (unit, delta) = match delta {
                    MouseScrollDelta::LineDelta(x, y) => {
                        (egui::MouseWheelUnit::Line, egui::vec2(x, y))
                    }
                    MouseScrollDelta::PixelDelta(p) => {
                        let p = p.to_logical::<f32>(window.scale_factor());
                        (egui::MouseWheelUnit::Point, egui::vec2(p.x, p.y))
                    }
                };
                self.input.events.push(Event::MouseWheel {
                    unit,
                    delta,
                    modifiers: self.input.modifiers,
                });
            }
            WindowEvent::KeyboardInput { event, .. } => self.keyboard(event),
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {}
            _ => return,
        }
        window.request_redraw();
    }
}
