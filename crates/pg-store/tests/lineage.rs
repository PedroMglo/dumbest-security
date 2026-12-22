#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![forbid(unsafe_code)]

#[path = "common/apache_auth_source.rs"]
mod apache_auth_source;
#[path = "lineage/bound_kubernetes.rs"]
mod bound_kubernetes;
#[path = "lineage/bound_kubernetes_comparisons.rs"]
mod bound_kubernetes_comparisons;
#[path = "../../storage/tests/common/mod.rs"]
mod common;
#[path = "../../storage/tests/common/lineage.rs"]
mod contract;
#[path = "lineage/format_lineage_sources.rs"]
mod format_lineage_sources;
#[path = "../../storage/tests/common/formats.rs"]
mod formats;
#[path = "lineage/gradle_workload_archive.rs"]
mod gradle_workload_archive;
#[path = "../../storage/tests/common/gradle_workload_archive.rs"]
mod gradle_workload_contract;
#[path = "../../storage/tests/common/identity_comparison.rs"]
mod identity_comparison;
#[path = "../../storage/tests/common/identity_journal.rs"]
mod identity_journal;
#[path = "common/java_tls_replay.rs"]
mod java_tls_replay;
#[path = "lineage/java_tls_workload_archive.rs"]
mod java_tls_workload_archive;
#[path = "../../storage/tests/common/java_tls_workload_archive.rs"]
mod java_tls_workload_contract;
#[path = "../../storage/tests/common/keepass.rs"]
mod keepass;
#[path = "lineage/keepass_sources.rs"]
mod keepass_sources;
#[path = "../../storage/tests/common/kubernetes.rs"]
mod kube_contract;
#[path = "lineage/move_review_archive.rs"]
mod move_review_archive;
#[path = "../../storage/tests/common/move_review_archive.rs"]
mod move_review_contract;
#[path = "lineage/occurrence_formats.rs"]
mod occurrence_formats;
#[path = "../../storage/tests/common/openpgp.rs"]
mod openpgp;
#[path = "common/openpgp_pair_source.rs"]
mod openpgp_pair_source;
#[path = "lineage/openpgp_sources.rs"]
mod openpgp_sources;
#[path = "lineage/openpgp_workload_archive.rs"]
mod openpgp_workload_archive;
#[path = "../../storage/tests/common/openpgp_workload_archive.rs"]
mod openpgp_workload_contract;
#[path = "lineage/pip_tls_workload_archive.rs"]
mod pip_tls_workload_archive;
#[path = "../../storage/tests/common/pip_tls_workload_archive.rs"]
mod pip_tls_workload_contract;
#[path = "../../storage/tests/common/reuse.rs"]
mod reuse;
#[path = "common/reuse_review.rs"]
mod reuse_review;
#[path = "../../storage/tests/common/reuse_review_archive.rs"]
mod reuse_review_archive;
#[path = "lineage/reuse_sources.rs"]
mod reuse_sources;
#[path = "../../storage/tests/common/ssh.rs"]
mod ssh;
#[path = "common/ssh_pair_source.rs"]
mod ssh_pair_source;
#[path = "lineage/ssh_sources.rs"]
mod ssh_sources;
#[path = "lineage/workload_objects.rs"]
mod workload_objects;
#[path = "../../storage/tests/common/x509.rs"]
mod x509;
#[path = "lineage/x509_sources.rs"]
mod x509_sources;

use common::Cluster;
use ds_domain::{
    credential_reuse::{
        review::{self, storage as reuse_review_store},
        ReusePage, ReuseSnapshot, ReuseStore,
    },
    formats::{comparison as format_comparison, FormatPage, FormatSnapshot, FormatStore},
    graph::{Confidence, Relation, ValidationMode},
    identity_lineage::snapshot::comparison::{self as identity_pair, storage as identity_store},
    identity_lineage::{
        journal::{self, Journal},
        snapshot::IdentitySnapshot,
    },
    keepass::{KeepassPage, KeepassSnapshot, KeepassStore},
    kubernetes::{self, comparison as kube_comparison, Snapshot as KubernetesSnapshot},
    openpgp::{OpenPgpPage, OpenPgpSnapshot, OpenPgpStore},
    scan_lineage::{capture, LineageStore, ScanLineage},
    ssh::{SshPage, SshSnapshot, SshStore},
    x509::{X509Page, X509Snapshot, X509Store},
    RunId,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    process::{Command, Output, Stdio},
};

use contract::FIXTURE;

fn invoke(cluster: &Cluster, operation: &str, run: &str, body: &[u8]) -> Output {
    let mut child = broker_command(cluster, operation, run)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(body);
    child.wait_with_output().unwrap()
}

fn broker_command(cluster: &Cluster, operation: &str, run: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ds-pg-store"));
    command
        .env_clear()
        .arg(operation)
        .arg(&cluster.root)
        .args(["55436", "postgres"]);
    if !run.is_empty() {
        command.arg(run);
    }
    command
}

#[track_caller]
fn refused(out: Output) {
    assert_eq!(out.status.code(), Some(1), "broker status: {}", out.status);
    assert!(out.stdout.is_empty());
    assert_eq!(out.stderr, b"{\"error\":\"storage_refused\"}\n");
}

fn result(out: Output) -> Value {
    assert!(out.status.success(), "{:?}", out.stderr);
    assert!(out.stderr.is_empty());
    serde_json::from_slice(&out.stdout).unwrap()
}

struct IsolatedBroker<'a>(&'a Cluster);

impl reuse_review_store::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_reuse_review(&mut self, run: &RunId, report: &review::Review) -> Result<(), ()> {
        let output = invoke(
            self.0,
            "put-reuse-review",
            run.as_str(),
            &report.encode().ok_or(())?,
        );
        if output.status.success() && result(output) == json!({"stored":true}) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn read_reuse_review(&self, run: &RunId) -> Result<Option<review::Review>, ()> {
        let output = invoke(self.0, "get-reuse-review", run.as_str(), b"");
        if output.status.success() {
            Ok(Some(review::Review::decode(&output.stdout).ok_or(())?))
        } else {
            refused(output);
            Ok(None)
        }
    }

    fn list_reuse_reviews(&self, after: Option<&RunId>) -> Result<reuse_review_store::Page, ()> {
        let output = invoke(
            self.0,
            "list-reuse-reviews",
            after.map_or("", RunId::as_str),
            b"",
        );
        serde_json::from_value(result(output)).map_err(|_| ())
    }
}

impl kubernetes::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_kubernetes(&mut self, run: &RunId, report: &KubernetesSnapshot) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-kubernetes",
            run.as_str(),
            &report.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_kubernetes(&self, run: &RunId) -> Result<Option<KubernetesSnapshot>, ()> {
        let out = invoke(self.0, "get-kubernetes", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(KubernetesSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_kubernetes(&self, after: Option<&RunId>) -> Result<kubernetes::Page, ()> {
        let out = invoke(
            self.0,
            "list-kubernetes",
            after.map_or("", RunId::as_str),
            b"",
        );
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl kube_comparison::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_kubernetes_comparison(
        &mut self,
        run: &RunId,
        comparison: &kube_comparison::Comparison,
    ) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-kubernetes-comparison",
            run.as_str(),
            &comparison.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_kubernetes_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<kube_comparison::Comparison>, ()> {
        let out = invoke(self.0, "get-kubernetes-comparison", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(
                kube_comparison::Comparison::decode(&out.stdout).unwrap(),
            ))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_kubernetes_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<kube_comparison::Page, ()> {
        let out = invoke(
            self.0,
            "list-kubernetes-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl KeepassStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_keepass(&mut self, run: &RunId, report: &KeepassSnapshot) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-keepass",
            run.as_str(),
            &report.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_keepass(&mut self, run: &RunId) -> Result<Option<KeepassSnapshot>, ()> {
        let out = invoke(self.0, "get-keepass", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(KeepassSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_keepass(&mut self, after: Option<&RunId>) -> Result<KeepassPage, ()> {
        let out = invoke(self.0, "list-keepass", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl X509Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_x509(&mut self, run: &RunId, report: &X509Snapshot) -> Result<(), ()> {
        let out = invoke(self.0, "put-x509", run.as_str(), &report.encode().unwrap());
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_x509(&mut self, run: &RunId) -> Result<Option<X509Snapshot>, ()> {
        let out = invoke(self.0, "get-x509", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(X509Snapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_x509(&mut self, after: Option<&RunId>) -> Result<X509Page, ()> {
        let out = invoke(self.0, "list-x509", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl SshStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_ssh(&mut self, run: &RunId, report: &SshSnapshot) -> Result<(), ()> {
        let out = invoke(self.0, "put-ssh", run.as_str(), &report.encode().unwrap());
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_ssh(&mut self, run: &RunId) -> Result<Option<SshSnapshot>, ()> {
        let out = invoke(self.0, "get-ssh", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(SshSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_ssh(&mut self, after: Option<&RunId>) -> Result<SshPage, ()> {
        let out = invoke(self.0, "list-ssh", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl OpenPgpStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_openpgp(&mut self, run: &RunId, report: &OpenPgpSnapshot) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-openpgp",
            run.as_str(),
            &report.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_openpgp(&mut self, run: &RunId) -> Result<Option<OpenPgpSnapshot>, ()> {
        let out = invoke(self.0, "get-openpgp", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(OpenPgpSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_openpgp(&mut self, after: Option<&RunId>) -> Result<OpenPgpPage, ()> {
        let out = invoke(self.0, "list-openpgp", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl ReuseStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_reuse(&mut self, run: &RunId, snapshot: &ReuseSnapshot) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-reuse",
            run.as_str(),
            &snapshot.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_reuse(&mut self, run: &RunId) -> Result<Option<ReuseSnapshot>, ()> {
        let out = invoke(self.0, "get-reuse", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(ReuseSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_reuse(&mut self, after: Option<&RunId>) -> Result<ReusePage, ()> {
        let out = invoke(self.0, "list-reuse", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl FormatStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_format(&mut self, run: &RunId, snapshot: &FormatSnapshot) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-format",
            run.as_str(),
            &snapshot.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_format(&mut self, run: &RunId) -> Result<Option<FormatSnapshot>, ()> {
        let out = invoke(self.0, "get-format", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(FormatSnapshot::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_formats(&mut self, after: Option<&RunId>) -> Result<FormatPage, ()> {
        let out = invoke(self.0, "list-formats", after.map_or("", RunId::as_str), b"");
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl format_comparison::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_format_comparison(
        &mut self,
        run: &RunId,
        pair: &format_comparison::ComparisonSnapshot,
    ) -> Result<(), ()> {
        let output = invoke(
            self.0,
            "put-format-comparison",
            run.as_str(),
            &pair.encode().unwrap(),
        );
        if output.status.success() {
            assert_eq!(result(output), json!({"stored":true}));
            Ok(())
        } else {
            refused(output);
            Err(())
        }
    }

    fn read_format_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<format_comparison::ComparisonSnapshot>, ()> {
        let output = invoke(self.0, "get-format-comparison", run.as_str(), b"");
        if output.status.success() {
            Ok(Some(
                format_comparison::ComparisonSnapshot::decode(&output.stdout).unwrap(),
            ))
        } else {
            refused(output);
            Ok(None)
        }
    }

    fn list_format_comparisons(
        &self,
        after: Option<&RunId>,
    ) -> Result<format_comparison::Page, ()> {
        let output = invoke(
            self.0,
            "list-format-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        if output.status.success() {
            Ok(serde_json::from_value(result(output)).unwrap())
        } else {
            refused(output);
            Err(())
        }
    }
}

impl identity_store::Store for IsolatedBroker<'_> {
    type Error = ();

    fn put_identity_comparison(
        &mut self,
        run: &RunId,
        pair: &identity_store::StoredComparison,
    ) -> Result<(), ()> {
        let out = invoke(
            self.0,
            "put-identity-comparison",
            run.as_str(),
            &pair.encode().unwrap(),
        );
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_identity_comparison(
        &self,
        run: &RunId,
    ) -> Result<Option<identity_store::StoredComparison>, ()> {
        let out = invoke(self.0, "get-identity-comparison", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(
                identity_store::StoredComparison::decode(&out.stdout).unwrap(),
            ))
        } else {
            refused(out);
            Ok(None)
        }
    }

    fn list_identity_comparisons(&self, after: Option<&RunId>) -> Result<identity_store::Page, ()> {
        let out = invoke(
            self.0,
            "list-identity-comparisons",
            after.map_or("", RunId::as_str),
            b"",
        );
        Ok(serde_json::from_value(result(out)).unwrap())
    }
}

#[test]
fn persists_only_portable_identity_comparisons_and_revalidates_lookahead() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let put = "put-identity-comparison";
    let get = "get-identity-comparison";
    let list = "list-identity-comparisons";
    let fixture = identity_comparison::FIXTURE;
    refused(invoke(&pg, put, "1", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0016_identity_comparison.sql"
    )));
    refused(invoke(&pg, put, "1", &[b' '; identity_pair::MAX_BYTES + 1]));
    let mut raw: Value = serde_json::from_slice(fixture).unwrap();
    raw["after"][0]["captures"][0]["path"] = json!("synthetic-canary");
    refused(invoke(&pg, put, "1", &serde_json::to_vec(&raw).unwrap()));
    let attachments = identity_comparison::ATTACHMENTS;
    let mut invalid: Value = serde_json::from_slice(attachments).unwrap();
    invalid["after"][0]["formats"]["through"] = json!(7);
    refused(invoke(
        &pg,
        put,
        "2",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let mut invalid: Value = serde_json::from_slice(attachments).unwrap();
    invalid["before"][0]["formats"]["declarations"][0]["sample"]["excerpt"] =
        json!("synthetic-canary");
    refused(invoke(
        &pg,
        put,
        "2",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    assert_eq!(
        result(invoke(&pg, put, "1", fixture)),
        json!({"stored":true})
    );
    identity_comparison::exercise(&mut IsolatedBroker(&pg));
    let mut conflicting: Value = serde_json::from_slice(fixture).unwrap();
    conflicting["before"][0]["context"]["asset"] = json!(8);
    conflicting["after"][0]["context"]["asset"] = json!(8);
    let competing = serde_json::to_vec(&conflicting).unwrap();
    let writes = [attachments, competing.as_slice()];
    let accepted = std::thread::scope(|scope| {
        let earlier = scope.spawn(|| invoke(&pg, put, "8100", writes[0]));
        let later = scope.spawn(|| invoke(&pg, put, "8100", writes[1]));
        [earlier.join().unwrap(), later.join().unwrap()].map(|out| {
            if out.status.success() {
                assert_eq!(result(out), json!({"stored":true}));
                true
            } else {
                refused(out);
                false
            }
        })
    });
    assert_ne!(accepted[0], accepted[1]);
    assert_eq!(
        result(invoke(&pg, get, "8100", b"")),
        serde_json::from_slice::<Value>(writes[usize::from(accepted[1])]).unwrap()
    );

    let output_path = pg.root.join("regular-identity-output");
    let file = std::fs::File::create_new(&output_path).unwrap();
    refused(broker_command(&pg, get, "1").stdout(file).output().unwrap());
    assert_eq!(std::fs::metadata(&output_path).unwrap().len(), 0);
    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.identity_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "1", b""));
    assert!(
        pg.sql("REVOKE UPDATE (snapshot) ON ds_private.identity_comparison_v1 FROM ds_coverage")
    );

    assert!(pg.sql(
        "UPDATE ds_private.identity_comparison_v1
        SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=9105"
    ));
    refused(invoke(&pg, get, "9105", b""));
    refused(invoke(&pg, list, "9100", b""));
}

impl Journal for IsolatedBroker<'_> {
    type Error = ();

    fn append(&mut self, event: journal::Event) -> Result<i64, ()> {
        let out = invoke(
            self.0,
            "put-identity-event",
            "",
            &serde_json::to_vec(&event).unwrap(),
        );
        if out.status.success() {
            result(out)["sequence"].as_i64().ok_or(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn membership(&self, query: journal::Query) -> Result<IdentitySnapshot, ()> {
        let out = invoke(
            self.0,
            "identity-snapshot",
            "",
            &serde_json::to_vec(&query).unwrap(),
        );
        if out.status.success() {
            Ok(serde_json::from_value(result(out)).unwrap())
        } else {
            refused(out);
            Err(())
        }
    }

    fn decision(&self, query: journal::DecisionQuery) -> Result<journal::Decision, ()> {
        serde_json::from_value(self.occurrence_query("identity-at", json!(query))?).map_err(|_| ())
    }

    fn occurrence_history(&self, query: journal::HistoryQuery) -> Result<journal::History, ()> {
        serde_json::from_value(self.occurrence_query("identity-events", json!(query))?)
            .map_err(|_| ())
    }

    fn asset_history(
        &self,
        query: journal::asset_history::Query,
    ) -> Result<journal::asset_history::Page, ()> {
        let out = invoke(
            self.0,
            "identity-asset-history",
            "",
            &serde_json::to_vec(&query).unwrap(),
        );
        if out.status.success() {
            assert!(out.stderr.is_empty());
            journal::asset_history::Page::decode(&out.stdout).ok_or(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn asset_timeline(
        &self,
        query: journal::asset_timeline::Query,
    ) -> Result<journal::asset_timeline::Page, ()> {
        let out = invoke(
            self.0,
            "identity-asset-timeline",
            "",
            &serde_json::to_vec(&query).unwrap(),
        );
        if out.status.success() {
            assert!(out.stderr.is_empty());
            journal::asset_timeline::Page::decode(&out.stdout).ok_or(())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl journal::capture_comparison::Store for IsolatedBroker<'_> {
    type Error = ();

    fn compare_captures(
        &self,
        query: journal::capture_comparison::Query,
    ) -> Result<journal::capture_comparison::Page, ()> {
        let bytes = serde_json::to_vec(&query).unwrap();
        let out = invoke(self.0, "compare-identities", "", &bytes);
        if out.status.success() {
            assert!(out.stderr.is_empty());
            journal::capture_comparison::Page::decode(&out.stdout).ok_or(())
        } else {
            refused(out);
            Err(())
        }
    }
}

impl IsolatedBroker<'_> {
    fn occurrence_query(&self, command: &str, query: Value) -> Result<Value, ()> {
        let out = invoke(self.0, command, "", &serde_json::to_vec(&query).unwrap());
        if out.status.success() {
            Ok(result(out))
        } else {
            refused(out);
            Err(())
        }
    }
}

impl journal::formats::FormatJournal for IsolatedBroker<'_> {
    fn declare_format(&mut self, command: journal::formats::Command) -> Result<i64, ()> {
        self.occurrence_query("declare-identity-format", json!(command))?["sequence"]
            .as_i64()
            .ok_or(())
    }
}

#[test]
fn compares_declared_identities_across_postgres_captures() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../migrations/postgres/0016_identity_comparison.sql"),
        include_str!("../../../migrations/postgres/0017_identity_journal.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    for fixture in identity_journal::capture_comparison_fixtures() {
        assert_eq!(
            fixture.snapshot.summary().unique_candidates,
            fixture.report.candidates.len() as u64
        );
        assert!(
            fixture.snapshot.graph().unwrap().graph() == fixture.graph.graph(),
            "capture fixture {} did not round-trip",
            fixture.run
        );
        assert_eq!(
            result(invoke(
                &pg,
                "put-scan",
                &fixture.run.to_string(),
                &serde_json::to_vec(&fixture.snapshot).unwrap(),
            )),
            json!({"stored":true})
        );
    }
    identity_journal::exercise_capture_comparison(&mut IsolatedBroker(&pg), None);
    identity_journal::exercise_asset_history(&mut IsolatedBroker(&pg));
    identity_journal::exercise_asset_timeline(&mut IsolatedBroker(&pg));
    let proof_query = identity_journal::seed_comparison_decisions(&mut IsolatedBroker(&pg));
    let proof = invoke(
        &pg,
        "identity-comparison-snapshot",
        "",
        &serde_json::to_vec(&proof_query).unwrap(),
    );
    assert!(proof.status.success());
    let snapshot = identity_pair::ComparisonSnapshot::decode(&proof.stdout).unwrap();
    identity_journal::assert_comparison_decisions(&snapshot);
    assert_eq!(
        result(invoke(&pg, "put-identity-comparison", "571", &proof.stdout)),
        json!({"stored":true})
    );
    let forged = identity_journal::forge_comparison_decision(&proof.stdout);
    assert!(identity_pair::ComparisonSnapshot::decode(&forged).is_some());
    refused(invoke(&pg, "put-identity-comparison", "572", &forged));
    assert_eq!(
        invoke(&pg, "get-identity-comparison", "571", b"").stdout,
        proof.stdout
    );
    assert_eq!(
        result(invoke(&pg, "list-identity-comparisons", "", b""))["runs"][0]
            ["membership_decisions_complete"],
        true
    );
    let asset_request = json!({"schema_version":1,"asset":identity_journal::HISTORY_ASSET});
    let asset_request = serde_json::to_vec(&asset_request).unwrap();
    let timeline_request = json!({
        "schema_version":1,"asset":identity_journal::TIMELINE_ASSET,
        "start_ns":identity_journal::START,"end_ns":identity_journal::END
    });
    let timeline_request = serde_json::to_vec(&timeline_request).unwrap();
    let request = json!({
        "schema_version":1,
        "first_run":940,
        "second_run":420,
        "effective_ns":identity_journal::LATER
    });
    let mut invalid = request.clone();
    invalid["location_tag"] = json!("CANARY");
    refused(invoke(
        &pg,
        "compare-identities",
        "",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    assert!(pg.sql("GRANT UPDATE ON ds_private.identity_event_v1 TO ds_coverage"));
    let bytes = serde_json::to_vec(&request).unwrap();
    refused(invoke(&pg, "compare-identities", "", &bytes));
    refused(invoke(&pg, "identity-asset-history", "", &asset_request));
    refused(invoke(&pg, "get-identity-comparison", "571", b""));
    refused(invoke(
        &pg,
        "identity-asset-timeline",
        "",
        &timeline_request,
    ));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.identity_event_v1 FROM ds_coverage"));
    assert!(pg.sql(
        "INSERT INTO ds_private.identity_event_v1
        (event_id,sequence,run_id,ordinal,prior,asset,version,effective_ns,recorded_ns)
        SELECT 53999,max(sequence)+1,420,112,NULL,197,1,1700000003000000000,1700000003000000000
        FROM ds_private.identity_event_v1"
    ));
    refused(invoke(&pg, "compare-identities", "", &bytes));
    refused(invoke(
        &pg,
        "identity-asset-history",
        "",
        br#"{"schema_version":1,"asset":197}"#,
    ));
    refused(invoke(
        &pg,
        "identity-asset-timeline",
        "",
        br#"{"schema_version":1,"asset":197,"start_ns":1700000002999999999,"end_ns":1700000007000000000}"#,
    ));
    assert!(pg.sql(
        "UPDATE ds_private.identity_event_v1
         SET sequence=(SELECT max(sequence)+1 FROM ds_private.identity_event_v1)
         WHERE event_id=400101"
    ));
    // The reordered sequence now sorts after the first page. The broker
    // validates just the selected page and its lookahead.
    let first = result(invoke(&pg, "identity-asset-history", "", &asset_request));
    assert!(first["next_after"].is_i64());
    let continuation = json!({
        "schema_version":1,"asset":identity_journal::HISTORY_ASSET,
        "through":first["through"],"after":first["next_after"]
    });
    refused(invoke(
        &pg,
        "identity-asset-history",
        "",
        &serde_json::to_vec(&continuation).unwrap(),
    ));
}

#[test]
fn identity_journal_replays_its_own_captures() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0004_scan.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let first = identity_journal::assignment();
    let request = serde_json::to_vec(&first).unwrap();
    refused(invoke(&pg, "put-identity-event", "", &request));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0017_identity_journal.sql"
    )));
    let fixture = ScanLineage::decode(FIXTURE).unwrap();
    let scan = serde_json::to_vec(fixture.scan()).unwrap();
    assert_eq!(
        result(invoke(&pg, "put-scan", "36", &scan)),
        json!({"stored":true})
    );
    let mut invalid = json!(first);
    invalid["path"] = json!("synthetic-canary");
    refused(invoke(
        &pg,
        "put-identity-event",
        "",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(&pg, "put-identity-event", "1", &request));
    let mut journal = IsolatedBroker(&pg);
    identity_journal::exercise(&mut journal);
    check_identity_formats(&pg, &mut journal);

    let compare = identity_journal::comparison();
    let input = serde_json::to_vec(&compare).unwrap();
    let reply = invoke(&pg, "identity-comparison-snapshot", "", &input);
    let expected = journal::ComparisonQuery::compare(compare, |query| journal.membership(query))
        .unwrap()
        .unwrap();
    assert_eq!(result(reply), json!(expected));
    assert!(pg.sql("GRANT UPDATE(asset) ON ds_private.identity_event_v1 TO ds_coverage"));
    refused(invoke(&pg, "identity-comparison-snapshot", "", &input));
    assert!(pg.sql("REVOKE UPDATE(asset) ON ds_private.identity_event_v1 FROM ds_coverage"));
    let output_path = pg.root.join("regular-journal-output");
    let output_file = std::fs::File::create_new(&output_path).unwrap();
    let mut child = broker_command(&pg, "identity-snapshot", "")
        .stdin(Stdio::piped())
        .stdout(output_file)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let query = identity_journal::query(identity_journal::START, Some(1));
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(&serde_json::to_vec(&query).unwrap());
    refused(child.wait_with_output().unwrap());
    assert_eq!(std::fs::metadata(output_path).unwrap().len(), 0);

    let candidate = journal::Event {
        event: 111,
        prior: Some(104),
        effective_ns: identity_journal::END + 2,
        ..first
    };
    let alternate = journal::Event {
        event: 112,
        version: 3,
        ..candidate
    };
    let outcomes = std::thread::scope(|scope| {
        let a = scope.spawn(|| IsolatedBroker(&pg).append(candidate).ok());
        let b = scope.spawn(|| IsolatedBroker(&pg).append(alternate).ok());
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert!(matches!(outcomes, [Some(5), None] | [None, Some(5)]));
    let pinned = journal::Query {
        through: Some(4),
        effective_ns: candidate.effective_ns,
        ..query
    };
    assert!(journal
        .membership(pinned)
        .unwrap()
        .graph()
        .unwrap()
        .graph()
        .nodes
        .is_empty());

    let mut crowded = json!(fixture.scan());
    for field in ["visited", "regular_file_visits", "unique_candidates"] {
        crowded["summary"][field] = json!(101);
    }
    crowded["profiles"] = json!(vec!["dotenv"; 101]);
    assert_eq!(
        result(invoke(
            &pg,
            "put-scan",
            "37",
            &serde_json::to_vec(&crowded).unwrap()
        )),
        json!({"stored":true})
    );
    for ordinal in 0..101 {
        let event = journal::Event {
            event: 1000 + ordinal,
            run: 37,
            ordinal,
            asset: 9,
            ..first
        };
        assert_eq!(journal.append(event), Ok(i64::from(ordinal) + 6));
    }
    let at = journal::Query {
        asset: 9,
        effective_ns: identity_journal::END,
        through: Some(106),
        ..query
    };
    let first_page = journal.membership(at).unwrap();
    assert_eq!(first_page.context().next_after, Some(105));
    assert!(first_page.graph().unwrap().node("occ.37.00099").is_some());
    assert!(first_page.graph().unwrap().node("occ.37.00100").is_none());
    let second_page = journal
        .membership(journal::Query { after: 105, ..at })
        .unwrap();
    assert_eq!(second_page.context().next_after, None);
    assert!(second_page.graph().unwrap().node("occ.37.00100").is_some());
    assert!(second_page.graph().unwrap().node("occ.37.00099").is_none());
    check_paged_identity_formats(&mut journal, at);
    let advance = journal::Event {
        event: 1200,
        prior: Some(1000),
        run: 37,
        asset: 8,
        effective_ns: identity_journal::LATER,
        ..first
    };
    assert_eq!(journal.append(advance), Ok(107));
    assert_eq!(json!(journal.membership(at).unwrap()), json!(first_page));
    check_identity_audit(&pg, advance);
    check_workload_receipts(&pg, &journal, &fixture, at);
    assert!(pg.sql("UPDATE ds_private.identity_event_v1 SET ordinal=102 WHERE event_id=1100"));
    refused(invoke(
        &pg,
        "identity-snapshot",
        "",
        &serde_json::to_vec(&at).unwrap(),
    ));
    check_occurrence_pages(&pg, &mut journal, &fixture);
}

fn check_identity_audit(pg: &Cluster, advance: journal::Event) {
    let first = br#"{"schema_version":1,"through":106}"#;
    let receive = |request| {
        let output = invoke(pg, "identity-journal", "", request);
        assert!(output.status.success() && output.stderr.is_empty());
        journal::audit::Page::decode(&output.stdout).unwrap()
    };
    let page = receive(first);
    assert_eq!(page.through, 106);
    assert_eq!(page.next_after, Some(32));
    assert_eq!(page.items.first().unwrap().current.sequence, 1);
    assert_eq!(page.items.last().unwrap().current.sequence, 32);
    assert!(page
        .items
        .iter()
        .any(|item| item.current.declaration.run == 36));
    assert!(page
        .items
        .iter()
        .any(|item| item.current.declaration.run == 37));
    let next = receive(br#"{"schema_version":1,"through":106,"after":32}"#);
    assert_eq!(next.items.first().unwrap().current.sequence, 33);
    assert_eq!(next.next_after, Some(64));
    let tail = receive(br#"{"schema_version":1,"through":106,"after":96}"#);
    assert_eq!(tail.items.last().unwrap().current.sequence, 106);
    assert_eq!(tail.next_after, None);
    let latest = receive(br#"{"schema_version":1,"through":107,"after":106}"#);
    let item = &latest.items[0];
    assert_eq!(item.current.declaration, advance);
    assert_eq!(item.previous.unwrap().sequence, 6);
    assert_eq!(receive(first), page);

    for malformed in [
        br#"{"schema_version":1,"after":32}"#.as_slice(),
        br#"{"schema_version":1,"through":108}"#,
        br#"{"schema_version":1,"path":"synthetic-canary"}"#,
    ] {
        refused(invoke(pg, "identity-journal", "", malformed));
    }
    assert!(pg.sql("UPDATE ds_private.identity_event_v1 SET sequence=108 WHERE sequence=33"));
    refused(invoke(pg, "identity-journal", "", first));
    assert!(pg.sql("UPDATE ds_private.identity_event_v1 SET sequence=33 WHERE sequence=108"));
    assert_eq!(receive(first), page);
}

fn check_paged_identity_formats(journal: &mut IsolatedBroker<'_>, query: journal::Query) {
    use journal::formats::{Command, FormatJournal, Source};

    for (event, expected) in [(1099, 5), (1100, 6)] {
        assert_eq!(
            journal.declare_format(Command {
                schema_version: 1,
                event,
                prior: 0,
                effective_ns: identity_journal::START,
                source: Some(Source {
                    run: 401,
                    position: 0
                }),
            }),
            Ok(expected)
        );
    }
    let first = journal
        .membership(journal::Query {
            with_format_evidence: true,
            ..query
        })
        .unwrap();
    assert_eq!(first.context().next_after, Some(105));
    let read = |snapshot: IdentitySnapshot| {
        IdentitySnapshot::decode_page(&serde_json::to_vec(&snapshot).unwrap())
            .unwrap()
            .formats
            .unwrap()
    };
    let first = read(first);
    assert_eq!(first.through, 6);
    assert_eq!(first.members.len(), 1);
    assert_eq!(first.members["occ.37.00099"].sequence, 5);
    let next = journal::Query {
        formats_through: Some(first.through),
        after: 105,
        ..query
    };
    let second = read(journal.membership(next).unwrap());
    assert_eq!(second.members.len(), 1);
    assert_eq!(second.members["occ.37.00100"].sequence, 6);
    let older = journal::Query {
        formats_through: Some(5),
        ..next
    };
    assert!(read(journal.membership(older).unwrap()).members.is_empty());
}

fn check_identity_formats(pg: &Cluster, journal: &mut IsolatedBroker<'_>) {
    use journal::formats::{Command, FormatJournal, Source};

    let select = journal::Query {
        with_format_evidence: true,
        ..identity_journal::query(identity_journal::LATER, Some(1))
    };
    assert!(journal.membership(select).is_err());
    for migration in [
        include_str!("../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../migrations/postgres/0019_identity_format_evidence.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    identity_journal::exercise_format_evidence(journal);
    let link = Command {
        schema_version: 1,
        event: 101,
        prior: 3,
        effective_ns: identity_journal::END,
        source: Some(Source {
            run: 401,
            position: 0,
        }),
    };
    let alternate = Command {
        source: Some(Source {
            run: 402,
            position: 0,
        }),
        ..link
    };
    let outcomes = std::thread::scope(|scope| {
        let first = scope.spawn(|| IsolatedBroker(pg).declare_format(link).ok());
        let second = scope.spawn(|| IsolatedBroker(pg).declare_format(alternate).ok());
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert!(matches!(outcomes, [Some(4), None] | [None, Some(4)]));
    let broken = json!({
        "schema_version": 1, "event": 101, "prior": 4,
        "effective_ns": identity_journal::END, "source": [401,0],
    });
    assert!(journal
        .occurrence_query("declare-identity-format", broken)
        .is_err());
    assert!(pg.sql(
        "UPDATE ds_private.identity_format_evidence_v1 SET sample_position=1 WHERE sequence=2"
    ));
    assert!(journal.membership(select).is_err());
    let first = journal::Query {
        formats_through: Some(1),
        ..select
    };
    assert_eq!(
        journal.membership(first).unwrap().formats_through(),
        Some(1)
    );
    assert!(pg.sql(
        "GRANT UPDATE(sample_position) ON ds_private.identity_format_evidence_v1 TO ds_coverage"
    ));
    assert!(journal.membership(first).is_err());
    assert!(pg.sql(
        "REVOKE UPDATE(sample_position) ON ds_private.identity_format_evidence_v1 FROM ds_coverage"
    ));
    assert!(pg.sql(
        "UPDATE ds_private.identity_format_evidence_v1 SET sample_position=0 WHERE sequence=2"
    ));
}

fn check_occurrence_pages(pg: &Cluster, journal: &mut IsolatedBroker<'_>, fixture: &ScanLineage) {
    use journal::occurrence_comparison;
    use journal::occurrence_snapshot::{Query, Snapshot};

    let mut partial = json!(fixture.scan());
    partial["summary"]["complete_within_requested_scope"] = json!(false);
    partial["summary"]["skipped"] = json!({"symlink":1});
    assert_eq!(
        result(invoke(
            pg,
            "put-scan",
            "38",
            &serde_json::to_vec(&partial).unwrap()
        )),
        json!({"stored":true})
    );
    let query = journal::HistoryQuery {
        schema_version: 1,
        run: 38,
        ordinal: 0,
        through: None,
        after: 0,
    };
    let decision = journal::DecisionQuery {
        schema_version: 1,
        run: 38,
        ordinal: 0,
        effective_ns: identity_journal::END,
        through: None,
    };
    let absent = journal.decision(decision).unwrap();
    assert!(absent.incomplete_source_coverage && absent.declaration.is_none());
    for index in 0..=100 {
        let event = journal::Event {
            run: 38,
            ordinal: 0,
            asset: 11,
            event: 3000 + index,
            prior: (index > 0).then_some(2999 + index),
            version: 1 + index,
            effective_ns: identity_journal::START + 100 - i64::from(index),
            ..identity_journal::assignment()
        };
        assert_eq!(journal.append(event), Ok(i64::from(index) + 108));
    }
    let first = journal.occurrence_history(query).unwrap();
    assert!(first.incomplete_source_coverage);
    assert_eq!(first.through, 208);
    assert_eq!(first.next_after, Some(207));
    assert_eq!(first.items.len(), 100);
    let old = journal::HistoryQuery {
        through: Some(first.through),
        ..query
    };
    let next = journal
        .occurrence_history(journal::HistoryQuery { after: 207, ..old })
        .unwrap();
    assert_eq!(next.previous_event, Some(3099));
    assert_eq!(next.items.len(), 1);
    assert_eq!(next.items[0].declaration.event, 3100);
    assert_eq!(next.next_after, None);
    let earliest = journal
        .decision(journal::DecisionQuery {
            effective_ns: identity_journal::START,
            through: Some(208),
            ..decision
        })
        .unwrap();
    assert_eq!(earliest.declaration.unwrap().declaration.event, 3100);
    let export = Query {
        schema_version: 1,
        run: 38,
        ordinal: 0,
        effective_ns: identity_journal::START,
        through: Some(208),
        after: 0,
    };
    let snapshot = |query: Query| {
        let request = serde_json::to_vec(&query).unwrap();
        let reply = invoke(pg, "identity-occurrence-snapshot", "", &request);
        assert!(
            reply.status.success() && reply.stderr.is_empty(),
            "{reply:?}"
        );
        Snapshot::decode(&reply.stdout).unwrap()
    };
    let combined = snapshot(export);
    assert_eq!(combined.decision(), &earliest);
    assert_eq!(combined.history(), &first);
    assert_eq!(
        snapshot(Query {
            after: 207,
            ..export
        })
        .history(),
        &next
    );
    let compare = occurrence_comparison::Query {
        schema_version: 1,
        run: 38,
        ordinal: 0,
        earlier_ns: identity_journal::START - 1,
        later_ns: identity_journal::START,
        through: Some(208),
        after: 0,
    };
    for (after, expected) in [(0, &first), (207, &next)] {
        let reply = invoke(
            pg,
            "identity-occurrence-comparison",
            "",
            &serde_json::to_vec(&occurrence_comparison::Query { after, ..compare }).unwrap(),
        );
        assert!(
            reply.status.success() && reply.stderr.is_empty(),
            "{reply:?}"
        );
        let paired = occurrence_comparison::Comparison::decode(&reply.stdout).unwrap();
        assert_eq!(paired.earlier().through, 208);
        assert!(paired.earlier().declaration.is_none());
        assert_eq!(paired.later(), &earliest);
        assert_eq!(paired.history(), expected);
        assert_eq!(paired.change(), occurrence_comparison::Change::Assigned);
    }

    let late = journal::Event {
        event: 3101,
        prior: Some(3100),
        run: 38,
        ordinal: 0,
        asset: 0,
        version: 0,
        effective_ns: identity_journal::START,
        ..identity_journal::assignment()
    };
    assert_eq!(journal.append(late), Ok(209));
    assert_eq!(journal.occurrence_history(old).unwrap(), first);
    assert_eq!(snapshot(export).decision(), &earliest);
    let reply = invoke(
        pg,
        "identity-occurrence-comparison",
        "",
        &serde_json::to_vec(&occurrence_comparison::Query {
            through: None,
            ..compare
        })
        .unwrap(),
    );
    assert!(
        reply.status.success() && reply.stderr.is_empty(),
        "{reply:?}"
    );
    let paired = occurrence_comparison::Comparison::decode(&reply.stdout).unwrap();
    assert_eq!(paired.earlier().through, 209);
    assert_eq!(paired.later().declaration.unwrap().declaration, late);
    assert_eq!(paired.change(), occurrence_comparison::Change::Withdrawn);
    assert_eq!(
        journal
            .decision(decision)
            .unwrap()
            .declaration
            .unwrap()
            .declaration,
        late
    );

    let input = serde_json::to_vec(&old).unwrap();
    let mut oversized = input.clone();
    oversized.resize(journal::MAX_COMMAND_BYTES + 1, b' ');
    refused(invoke(pg, "identity-events", "", &oversized));
    let mut raw = json!(old);
    raw["path"] = json!("synthetic-canary");
    refused(invoke(
        pg,
        "identity-events",
        "",
        &serde_json::to_vec(&raw).unwrap(),
    ));
    assert!(pg.sql(
        "BEGIN;
        UPDATE ds_private.identity_event_v1 SET sequence=210 WHERE event_id=3099;
        UPDATE ds_private.identity_event_v1 SET sequence=207 WHERE event_id=3100;
        UPDATE ds_private.identity_event_v1 SET sequence=208 WHERE event_id=3099;
        COMMIT"
    ));
    refused(invoke(pg, "identity-events", "", &input));
    refused(invoke(
        pg,
        "identity-occurrence-snapshot",
        "",
        &serde_json::to_vec(&export).unwrap(),
    ));
}

fn check_workload_receipts(
    pg: &Cluster,
    journal: &IsolatedBroker<'_>,
    fixture: &ScanLineage,
    crowded: journal::Query,
) {
    let attach = "attach-workload-references";
    let with_references = journal::Query {
        with_references: true,
        ..identity_journal::query(identity_journal::LATER, Some(2))
    };
    assert!(journal.membership(with_references).is_err());
    refused(invoke(pg, attach, "36", b""));
    for sql in [
        include_str!("../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(sql));
    }
    refused(invoke(pg, attach, "36", b""));
    let input = serde_json::to_vec(fixture).unwrap();
    assert_eq!(
        result(invoke(pg, "put-lineage", "36", &input)),
        json!({"stored":true})
    );
    let previous = journal.membership(with_references).unwrap();
    let receipt_page = |query: &[u8]| invoke(pg, "workload-receipt-page", "", query);
    let latest = br#"{"schema_version":1}"#;
    assert_eq!(result(receipt_page(latest))["receipts"], json!([]));
    assert_eq!(previous.context().references_through, Some(0));
    assert!(previous.graph().unwrap().node("workload.36.9").is_none());
    let outcomes = std::thread::scope(|scope| {
        let a = scope.spawn(|| result(invoke(pg, attach, "36", b"")));
        let b = scope.spawn(|| result(invoke(pg, attach, "36", b"")));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(outcomes, [json!({"sequence":1}), json!({"sequence":1})]);
    assert_eq!(result(invoke(pg, attach, "36", b"")), json!({"sequence":1}));
    let page = result(receipt_page(latest));
    assert_eq!(page["through"], 1);
    assert_eq!(page["receipts"][0]["capture"], 36);
    assert_eq!(
        page["receipts"][0]["references"],
        fixture.references().len()
    );
    assert!(ds_domain::scan_lineage::receipt_page::Page::decode(
        &serde_json::to_vec(&page).unwrap()
    )
    .is_some());
    refused(receipt_page(br#"{"schema_version":1,"through":2}"#));
    let historical = journal::Query {
        references_through: Some(0),
        ..with_references
    };
    assert_eq!(
        json!(journal.membership(historical).unwrap()),
        json!(previous)
    );
    identity_journal::exercise_references(journal);
    let mut comparison = identity_journal::comparison();
    comparison.with_references = true;
    let expected = comparison
        .compare(|query| journal.membership(query))
        .unwrap()
        .unwrap();
    let bytes = serde_json::to_vec(&comparison).unwrap();
    assert_eq!(
        result(invoke(pg, "identity-comparison-snapshot", "", &bytes)),
        json!(expected)
    );

    let bounded = journal::Query {
        with_references: true,
        ..crowded
    };
    let first = journal.membership(bounded).unwrap();
    assert_eq!(first.context().next_after, Some(37));
    assert!(first.graph().unwrap().node("occ.37.00031").is_some());
    assert!(first.graph().unwrap().node("occ.37.00032").is_none());
    let next = journal
        .membership(journal::Query {
            after: 37,
            references_through: Some(1),
            ..bounded
        })
        .unwrap();
    assert!(next.graph().unwrap().node("occ.37.00032").is_some());
    assert!(next.graph().unwrap().node("occ.37.00031").is_none());
    assert!(pg.sql("GRANT UPDATE(sequence) ON ds_private.workload_receipt_v1 TO ds_coverage"));
    refused(invoke(pg, "identity-comparison-snapshot", "", &bytes));
    refused(receipt_page(latest));
    assert!(pg.sql("REVOKE UPDATE(sequence) ON ds_private.workload_receipt_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.lineage_v1 SET declarations=declarations || convert_to(' ', 'UTF8') WHERE run_id=36"));
    refused(invoke(pg, "identity-comparison-snapshot", "", &bytes));
    refused(receipt_page(latest));
    assert_eq!(
        result(receipt_page(br#"{"schema_version":1,"through":0}"#))["receipts"],
        json!([])
    );
    refused(invoke(pg, attach, "36", b""));
    // Older cutoffs still have no attachment to interpret.
    assert_eq!(
        json!(journal.membership(historical).unwrap()),
        json!(previous)
    );
}

impl LineageStore for IsolatedBroker<'_> {
    type Error = ();

    fn put_lineage(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<(), ()> {
        let bytes = serde_json::to_vec(lineage).unwrap();
        let out = invoke(self.0, "put-lineage", run.as_str(), &bytes);
        if out.status.success() {
            assert_eq!(result(out), json!({"stored":true}));
            Ok(())
        } else {
            refused(out);
            Err(())
        }
    }

    fn read_lineage(&mut self, run: &RunId) -> Result<Option<ScanLineage>, ()> {
        let out = invoke(self.0, "get-lineage", run.as_str(), b"");
        if out.status.success() {
            Ok(Some(ScanLineage::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Ok(None)
        }
    }
}

impl capture::Reader for IsolatedBroker<'_> {
    type Error = ();

    fn read_capture_lineage(
        &mut self,
        run: &RunId,
        request: capture::Request,
    ) -> Result<Option<capture::CaptureLineage>, ()> {
        let out = invoke(
            self.0,
            "capture-lineage-snapshot",
            run.as_str(),
            &serde_json::to_vec(&request).unwrap(),
        );
        if out.status.success() {
            Ok(Some(capture::CaptureLineage::decode(&out.stdout).unwrap()))
        } else {
            refused(out);
            Err(())
        }
    }
}

impl capture::Writer for IsolatedBroker<'_> {
    fn put_lineage_with_receipt(&mut self, run: &RunId, lineage: &ScanLineage) -> Result<i64, ()> {
        let out = invoke(
            self.0,
            "put-lineage-with-receipt",
            run.as_str(),
            &serde_json::to_vec(lineage).unwrap(),
        );
        if !out.status.success() {
            refused(out);
            return Err(());
        }
        let reply = result(out);
        assert_eq!(reply["stored"], true);
        Ok(reply["sequence"].as_i64().unwrap())
    }
}

#[test]
fn format_comparisons_use_the_isolated_broker_and_require_canonical_records() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let put = "put-format-comparison";
    let get = "get-format-comparison";
    let list = "list-format-comparisons";
    let [first, second] = formats::comparisons();
    let bytes = first.encode().unwrap();
    refused(invoke(&pg, put, "1", &bytes));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0015_format_comparison.sql"
    )));
    refused(invoke(&pg, put, "01", &bytes));
    refused(invoke(
        &pg,
        put,
        "1",
        &[b' '; format_comparison::MAX_BYTES + 1],
    ));
    let mut invalid = json!(first);
    invalid["earlier"]["path"] = json!("synthetic-private-name");
    refused(invoke(
        &pg,
        put,
        "1",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    formats::exercise_comparisons(&mut IsolatedBroker(&pg));
    let output_path = pg.root.join("regular-comparison-output");
    let output_file = std::fs::File::create_new(&output_path).unwrap();
    refused(
        broker_command(&pg, get, "9001")
            .stdout(output_file)
            .output()
            .unwrap(),
    );
    assert_eq!(std::fs::metadata(output_path).unwrap().len(), 0);

    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.format_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "9001", b""));
    assert!(pg.sql("REVOKE UPDATE (snapshot) ON ds_private.format_comparison_v1 FROM ds_coverage"));

    let writes = [bytes, second.encode().unwrap()];
    let accepted = std::thread::scope(|scope| {
        let a = scope.spawn(|| invoke(&pg, put, "8100", &writes[0]));
        let b = scope.spawn(|| invoke(&pg, put, "8100", &writes[1]));
        [a.join().unwrap(), b.join().unwrap()].map(|output| {
            if output.status.success() {
                assert_eq!(result(output), json!({"stored":true}));
                true
            } else {
                refused(output);
                false
            }
        })
    });
    assert_ne!(accepted[0], accepted[1]);
    assert_eq!(
        result(invoke(&pg, get, "8100", b"")),
        if accepted[0] {
            json!(first)
        } else {
            json!(second)
        }
    );

    assert!(pg.sql("UPDATE ds_private.format_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=9101"));
    refused(invoke(&pg, get, "9101", b""));
    refused(invoke(&pg, list, "9000", b""));
    assert_eq!(result(invoke(&pg, get, "9001", b"")), json!(first));
}

#[test]
fn format_lineage_keeps_the_exact_capture_and_declared_workloads() {
    use ds_domain::formats::{
        lineage::{
            compose_secrets::{
                ComposeSecretBinding, ComposeSecretUse, ComposeSecrets, ComposeServiceCoverage,
            },
            FormatLineage, MAX_BYTES,
        },
        CredentialValueKind, Format,
    };

    let pg = Cluster::create();
    pg.setup_role();
    for sql in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0006_formats.sql"),
    ] {
        assert!(pg.sql(sql));
    }
    let fixture = include_bytes!("../../../fixtures/format-lineage-v1.json");
    let lineage = FormatLineage::decode(fixture).unwrap();
    let base = lineage.format().encode().unwrap();
    let put = "put-format-lineage";
    let get = "get-format-lineage";
    let stored = json!({"stored":true});
    assert_eq!(result(invoke(&pg, "put-format", "1", &base)), stored);
    refused(invoke(&pg, put, "1", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0021_format_lineage.sql"
    )));
    refused(invoke(&pg, put, "2", fixture));
    refused(invoke(&pg, put, "1", &[b' '; MAX_BYTES + 1]));
    let mut other_capture = serde_json::to_value(lineage.format()).unwrap();
    other_capture["observed_at"] = json!("2026-02-28T00:00:00Z");
    assert_eq!(
        result(invoke(
            &pg,
            "put-format",
            "2",
            &serde_json::to_vec(&other_capture).unwrap()
        )),
        stored
    );
    refused(invoke(&pg, put, "2", fixture));
    for _ in 0..2 {
        assert_eq!(result(invoke(&pg, put, "1", fixture)), stored);
    }
    let reopened = invoke(&pg, get, "1", b"");
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        FormatLineage::decode(&reopened.stdout).as_ref(),
        Some(&lineage)
    );

    let mut compose: Value = serde_json::from_slice(fixture).unwrap();
    compose["format"]["rule_version"] = json!(ds_domain::formats::RULE_VERSION);
    compose["format"]["samples"][0][0] = json!("compose_manifest");
    compose["format"]["samples"][1][0] = json!("dockerfile");
    let compose_bytes = serde_json::to_vec(&compose).unwrap();
    let compose_lineage = FormatLineage::decode(&compose_bytes).unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format",
            "3",
            &compose_lineage.format().encode().unwrap()
        )),
        stored
    );
    assert_eq!(result(invoke(&pg, put, "3", &compose_bytes)), stored);
    let reopened = invoke(&pg, get, "3", b"");
    assert_eq!(result(reopened), compose);
    let graph = compose_lineage.graph().unwrap();
    for format in [Format::ComposeManifest, Format::Dockerfile] {
        let rule_id = ds_domain::formats::FormatEvidence::Detected(format).rule_id();
        assert!(graph
            .graph()
            .observations
            .iter()
            .any(|observation| observation.rule_id == rule_id));
    }
    let format = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![
            (
                Format::ComposeManifest,
                CredentialValueKind::Reference.into(),
            ),
            (Format::Dockerfile, CredentialValueKind::Reference.into()),
        ],
        None,
    )
    .unwrap();
    use ds_domain::formats::lineage::compose_builds::ComposeBuild;
    use ds_domain::formats::lineage::compose_mounts::{
        ComposeMountBinding, ComposeMountCoverage, ComposeMounts,
    };
    let resolved = FormatLineage::from_compose_with_builds(
        format,
        ComposeSecrets {
            services: vec![ComposeServiceCoverage::default()],
            bindings: vec![ComposeSecretBinding {
                workload: 1,
                occurrence: 1,
                usage: ComposeSecretUse::ServiceAndBuild,
            }],
        },
        vec![ComposeBuild::Selected { occurrence: 1 }],
    )
    .unwrap()
    .with_compose_mounts(ComposeMounts {
        services: vec![ComposeMountCoverage {
            assessed: true,
            ..Default::default()
        }],
        bindings: vec![ComposeMountBinding {
            workload: 1,
            occurrence: 1,
            mounts: 1,
        }],
    })
    .unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format",
            "4",
            &resolved.format().encode().unwrap()
        )),
        stored
    );
    assert_eq!(
        result(invoke(&pg, put, "4", &resolved.encode().unwrap())),
        stored
    );
    let reopened = invoke(&pg, get, "4", b"");
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        FormatLineage::decode(&reopened.stdout).as_ref(),
        Some(&resolved)
    );

    use ds_domain::formats::lineage::{
        compose_environment::{ComposeEnvironment, EnvironmentBinding},
        environment_files::EnvironmentFileRequirement,
    };
    let environment = resolved
        .with_compose_environment(ComposeEnvironment {
            services: vec![Default::default()],
            bindings: vec![EnvironmentBinding {
                workload: 1,
                occurrence: 1,
                requirement: EnvironmentFileRequirement::Optional,
            }],
        })
        .unwrap();
    assert_eq!(
        result(invoke(
            &pg,
            "put-format",
            "5",
            &environment.format().encode().unwrap()
        )),
        stored
    );
    let bytes = environment.encode().unwrap();
    let mut invalid: Value = serde_json::from_slice(&bytes).unwrap();
    invalid["compose_environment"]["bindings"][0]["occurrence"] = json!(0);
    refused(invoke(
        &pg,
        put,
        "5",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    assert_eq!(result(invoke(&pg, put, "5", &bytes)), stored);
    let reopened = invoke(&pg, get, "5", b"");
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(
        FormatLineage::decode(&reopened.stdout).as_ref(),
        Some(&environment)
    );

    let mut different: Value = serde_json::from_slice(fixture).unwrap();
    different["references"][1]["workload"] = json!(10);
    refused(invoke(
        &pg,
        put,
        "1",
        &serde_json::to_vec(&different).unwrap(),
    ));
    assert!(pg.sql(
        "UPDATE ds_private.format_v1 SET snapshot=
        (SELECT snapshot FROM ds_private.format_v1 WHERE run_id=2) WHERE run_id=1"
    ));
    refused(invoke(&pg, get, "1", b""));
    assert_eq!(result(invoke(&pg, "get-format", "1", b"")), other_capture);
}

#[test]
fn compose_comparisons_reopen_through_the_isolated_broker() {
    use ds_domain::formats::lineage::compose_comparison::{Comparison, MAX_BYTES, PAGE_SIZE};

    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let fixture = include_bytes!("../../../fixtures/compose-lineage-comparison-v1.json");
    let pair = Comparison::decode(fixture).unwrap();
    let put = "put-compose-lineage-comparison";
    let get = "get-compose-lineage-comparison";
    let list = "list-compose-lineage-comparisons";
    refused(invoke(&pg, put, "1", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0023_compose_comparison.sql"
    )));
    refused(invoke(&pg, put, "01", fixture));
    refused(invoke(&pg, put, "1", &[b' '; MAX_BYTES + 1]));
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, put, "1", fixture)),
            json!({"stored":true})
        );
    }
    let mut different = json!(pair);
    different["alignment"]["services"] = json!([]);
    refused(invoke(
        &pg,
        put,
        "1",
        &serde_json::to_vec(&different).unwrap(),
    ));
    assert_eq!(result(invoke(&pg, get, "1", b"")), json!(pair));
    let output_path = pg.root.join("regular-compose-output");
    refused(
        broker_command(&pg, get, "1")
            .stdout(std::fs::File::create_new(&output_path).unwrap())
            .output()
            .unwrap(),
    );
    assert_eq!(std::fs::metadata(output_path).unwrap().len(), 0);
    for run in 2..=PAGE_SIZE + 1 {
        assert_eq!(
            result(invoke(&pg, put, &run.to_string(), fixture)),
            json!({"stored":true})
        );
    }
    let window = result(invoke(&pg, list, "", b""));
    assert_eq!(window["runs"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(window["runs"][0]["paired_targets"], 3);
    let last = result(invoke(
        &pg,
        list,
        window["next_after"].as_str().unwrap(),
        b"",
    ));
    assert_eq!(last["runs"].as_array().unwrap().len(), 1);
    assert_eq!(last["runs"][0]["run"], (PAGE_SIZE + 1).to_string());

    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.compose_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "1", b""));
    assert!(pg.sql("REVOKE UPDATE (snapshot) ON ds_private.compose_comparison_v1 FROM ds_coverage"));
    let tamper = format!("UPDATE ds_private.compose_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={}", PAGE_SIZE + 1);
    assert!(pg.sql(&tamper));
    refused(invoke(&pg, get, &(PAGE_SIZE + 1).to_string(), b""));
    refused(invoke(&pg, list, "", b""));
}

#[test]
fn systemd_comparisons_reopen_through_the_isolated_broker() {
    use ds_domain::formats::lineage::{
        systemd_comparison::{Comparison, MAX_BYTES, PAGE_SIZE},
        FormatLineage,
    };

    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let put = "put-systemd-lineage-comparison";
    let get = "get-systemd-lineage-comparison";
    let list = "list-systemd-lineage-comparisons";
    let fixture = include_bytes!("../../../fixtures/systemd-lineage-comparison-v1.json");
    let pair = Comparison::decode(fixture).unwrap();
    refused(invoke(&pg, put, "1", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0022_systemd_comparison.sql"
    )));
    refused(invoke(&pg, put, "01", fixture));
    refused(invoke(&pg, put, "1", &[b' '; MAX_BYTES + 1]));
    let mut different = json!(pair);
    different["alignment"]["services"] = json!([]);
    let different = serde_json::to_vec(&different).unwrap();
    assert!(Comparison::decode(&different).is_some());
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, put, "1", fixture)),
            json!({"stored":true})
        );
    }
    refused(invoke(&pg, put, "1", &different));
    let reopened = invoke(&pg, get, "1", b"");
    assert!(reopened.status.success() && reopened.stderr.is_empty());
    assert_eq!(Comparison::decode(&reopened.stdout).as_ref(), Some(&pair));
    let output_path = pg.root.join("regular-systemd-output");
    refused(
        broker_command(&pg, get, "1")
            .stdout(std::fs::File::create_new(&output_path).unwrap())
            .output()
            .unwrap(),
    );
    assert_eq!(std::fs::metadata(output_path).unwrap().len(), 0);

    let mut named = json!(pair);
    named["later"]["schema_version"] = json!(4);
    named["later"]["format"]["rule_version"] = json!(ds_domain::formats::RULE_VERSION);
    named["later"]["format"]["samples"][1] = json!(["systemd_environment_file", true]);
    named["later"]["systemd"][0]["deferred"] = json!(0);
    named["later"]["systemd_names"] = json!({
        "services":[{"unmatched":0,"ambiguous":1}],
        "bindings":[{"workload":1,"occurrence":1}]
    });
    named["later"]["environment_files"] = json!({
        "services":[{"unmatched_required":1,"unmatched_optional":0,"deferred":0}],
        "bindings":[{"workload":1,"occurrence":1,"requirement":"optional","environment_only":false}]
    });
    let lineage = FormatLineage::decode(&serde_json::to_vec(&named["later"]).unwrap()).unwrap();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0006_formats.sql"
    )));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0021_format_lineage.sql"
    )));
    assert_eq!(
        result(invoke(
            &pg,
            "put-format",
            "1",
            &lineage.format().encode().unwrap()
        )),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(
            &pg,
            "put-format-lineage",
            "1",
            &lineage.encode().unwrap()
        )),
        json!({"stored":true})
    );
    let reopened = result(invoke(&pg, "get-format-lineage", "1", b""));
    assert_eq!(reopened, named["later"]);

    for run in 2..=PAGE_SIZE {
        assert_eq!(
            result(invoke(&pg, put, &run.to_string(), fixture)),
            json!({"stored":true})
        );
    }
    let last_run = (PAGE_SIZE + 1).to_string();
    assert_eq!(
        result(invoke(
            &pg,
            put,
            &last_run,
            &serde_json::to_vec(&named).unwrap()
        )),
        json!({"stored":true})
    );
    let stored = invoke(&pg, get, &last_run, b"");
    let reopened_pair = Comparison::decode(&stored.stdout).unwrap();
    assert_eq!(result(stored), named);
    let comparison = json!(reopened_pair.report().unwrap());
    let evidence = &comparison["target_evidence"][1];
    assert_eq!(evidence["later"]["position"], 1);
    assert_eq!(evidence["comparability"], "different_detector_rules");
    assert!(evidence["recorded_later"]
        .as_array()
        .unwrap()
        .contains(&json!("systemd-environment-file")));
    let window = result(invoke(&pg, list, "", b""));
    assert_eq!(window["runs"].as_array().unwrap().len(), PAGE_SIZE);
    assert_eq!(window["runs"][0]["earlier_references"], 1);
    assert_eq!(window["runs"][0]["paired_targets"], 2);
    let cursor = window["next_after"].as_str().unwrap();
    let last = result(invoke(&pg, list, cursor, b""));
    assert_eq!(last["runs"].as_array().unwrap().len(), 1);
    assert_eq!(last["runs"][0]["run"], (PAGE_SIZE + 1).to_string());
    assert_eq!(last["next_after"], Value::Null);

    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.systemd_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "1", b""));
    assert!(pg.sql("REVOKE UPDATE (snapshot) ON ds_private.systemd_comparison_v1 FROM ds_coverage"));
    let tamper = format!("UPDATE ds_private.systemd_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={}", PAGE_SIZE + 1);
    assert!(pg.sql(&tamper));
    refused(invoke(&pg, get, &(PAGE_SIZE + 1).to_string(), b""));
    refused(invoke(&pg, list, "", b""));
}

#[test]
fn format_snapshots_use_the_isolated_broker_and_require_immutable_results() {
    use ds_domain::formats::{CredentialValueKind, Format, FormatSnapshot};

    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let [tree, single] = formats::records();
    let tree_bytes = tree.encode().unwrap();
    let single_bytes = single.encode().unwrap();
    refused(invoke(&pg, "put-format", "1", &tree_bytes));
    refused(invoke(&pg, "list-formats", "", b""));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0006_formats.sql"
    )));
    formats::exercise(
        &mut IsolatedBroker(&pg),
        [&RunId::parse("1").unwrap(), &RunId::parse("2").unwrap()],
    );
    formats::exercise_tree_window(&mut IsolatedBroker(&pg));
    formats::exercise_paging(&mut IsolatedBroker(&pg));
    for bad in ["0", "01", "4294967296", "../"] {
        refused(invoke(&pg, "list-formats", bad, b""));
    }

    let mut invalid = json!(tree);
    invalid["path"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        "put-format",
        "3",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(&pg, "put-format", "3", &[b' '; 4097]));
    refused(invoke(&pg, "get-format", "3", b""));
    refused(invoke(&pg, "get-format", "01", b""));
    refused(invoke(&pg, "get", "1", b""));

    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-format", "3", &tree_bytes));
        let second = scope.spawn(|| invoke(&pg, "put-format", "3", &single_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        refused(second);
        tree
    } else {
        refused(first);
        assert!(second.status.success());
        single
    };
    assert_eq!(result(invoke(&pg, "get-format", "3", b"")), json!(winner));

    let state = FormatSnapshot::with_credential_values(
        "2026-03-01T00:00:00Z",
        vec![(
            Format::TerraformStateJson,
            CredentialValueKind::Unclassified.into(),
        )],
        None,
    )
    .unwrap();
    assert!(invoke(&pg, "put-format", "4", &state.encode().unwrap())
        .status
        .success());
    assert_eq!(result(invoke(&pg, "get-format", "4", b"")), json!(state));

    assert!(pg.sql("GRANT UPDATE ON ds_private.format_v1 TO ds_coverage"));
    refused(invoke(&pg, "get-format", "1", b""));
    refused(invoke(&pg, "list-formats", "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.format_v1 FROM ds_coverage"));
    assert!(invoke(&pg, "get-format", "1", b"").status.success());
    // Fixture-only owner write bypasses the worker. The stored form is invalid.
    assert!(pg.sql("UPDATE ds_private.format_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=1"));
    refused(invoke(&pg, "get-format", "1", b""));
    refused(invoke(&pg, "put-format", "1", &tree_bytes));
    assert!(pg.sql("UPDATE ds_private.format_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=8101"));
    refused(invoke(&pg, "list-formats", "8000", b""));
}

#[test]
fn credential_reuse_snapshots_use_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let [matched, paired] = reuse::records();
    let first_bytes = matched.encode().unwrap();
    let second_bytes = paired.encode().unwrap();
    refused(invoke(&pg, "put-reuse", "1", &first_bytes));
    refused(invoke(&pg, "list-reuse", "", b""));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0007_credential_reuse.sql"
    )));
    reuse::exercise(
        &mut IsolatedBroker(&pg),
        [&RunId::parse("1").unwrap(), &RunId::parse("2").unwrap()],
    );
    reuse::exercise_paging(&mut IsolatedBroker(&pg));
    reuse::exercise_recorded(&mut IsolatedBroker(&pg));
    for bad in ["0", "02", "4294967296", "../"] {
        refused(invoke(&pg, "list-reuse", bad, b""));
    }
    let mut invalid = json!(matched);
    invalid["slots"][0]["value"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        "put-reuse",
        "3",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(&pg, "put-reuse", "3", &[b' '; 8193]));
    refused(invoke(&pg, "get", "1", b""));
    refused(invoke(&pg, "get-reuse", "3", b""));

    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-reuse", "3", &first_bytes));
        let second = scope.spawn(|| invoke(&pg, "put-reuse", "3", &second_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        refused(second);
        matched
    } else {
        refused(first);
        assert!(second.status.success());
        paired
    };
    assert_eq!(result(invoke(&pg, "get-reuse", "3", b"")), json!(winner));

    assert!(pg.sql("GRANT UPDATE ON ds_private.credential_reuse_v1 TO ds_coverage"));
    refused(invoke(&pg, "get-reuse", "1", b""));
    refused(invoke(&pg, "list-reuse", "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.credential_reuse_v1 FROM ds_coverage"));
    assert!(invoke(&pg, "get-reuse", "1", b"").status.success());
    assert!(pg.sql("UPDATE ds_private.credential_reuse_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id IN (1,8101)"));
    refused(invoke(&pg, "get-reuse", "1", b""));
    refused(invoke(&pg, "list-reuse", "8000", b""));
}

#[test]
fn archived_reuse_reviews_keep_producer_positions_in_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let [explicit, _, reviewed] = reuse_review_archive::reviews();
    let before = explicit.encode().unwrap();
    let with_workloads = reviewed.encode().unwrap();
    refused(invoke(&pg, "put-reuse-review", "61", &before));
    refused(invoke(&pg, "list-reuse-reviews", "", b""));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0025_credential_reuse_review.sql"
    )));
    reuse_review_archive::exercise(&mut IsolatedBroker(&pg));

    let mut invalid = json!(reviewed);
    invalid["workload_references"]["earlier"]["batch"]["items"][0]["path"] =
        json!("synthetic-canary");
    refused(invoke(
        &pg,
        "put-reuse-review",
        "64",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(&pg, "get-reuse-review", "64", b""));
    for bad in ["0", "061", "4294967296", "../"] {
        refused(invoke(&pg, "list-reuse-reviews", bad, b""));
    }
    let [a, b] = std::thread::scope(|scope| {
        let a = scope.spawn(|| invoke(&pg, "put-reuse-review", "64", &before));
        let b = scope.spawn(|| invoke(&pg, "put-reuse-review", "64", &with_workloads));
        [a.join().unwrap(), b.join().unwrap()]
    });
    let winner = if a.status.success() {
        refused(b);
        explicit
    } else {
        refused(a);
        assert!(b.status.success());
        reviewed
    };
    assert_eq!(
        result(invoke(&pg, "get-reuse-review", "64", b"")),
        json!(winner)
    );

    assert!(pg.sql("INSERT INTO ds_private.credential_reuse_review_v1 SELECT id,snapshot
        FROM generate_series(8101,8201) AS id CROSS JOIN ds_private.credential_reuse_review_v1 WHERE run_id=63"));
    let first = result(invoke(&pg, "list-reuse-reviews", "8100", b""));
    assert_eq!(first["runs"].as_array().unwrap().len(), 100);
    assert_eq!(first["next_after"], "8200");
    let second = result(invoke(&pg, "list-reuse-reviews", "8200", b""));
    assert_eq!(second["runs"].as_array().unwrap().len(), 1);
    assert_eq!(second["runs"][0]["run"], "8201");

    assert!(pg.sql("GRANT UPDATE ON ds_private.credential_reuse_review_v1 TO ds_coverage"));
    refused(invoke(&pg, "get-reuse-review", "63", b""));
    refused(invoke(&pg, "list-reuse-reviews", "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.credential_reuse_review_v1 FROM ds_coverage"));
    assert!(invoke(&pg, "get-reuse-review", "63", b"").status.success());
    assert!(pg.sql("UPDATE ds_private.credential_reuse_review_v1 SET snapshot=snapshot||convert_to(' ', 'UTF8') WHERE run_id IN (63,8201)"));
    refused(invoke(&pg, "get-reuse-review", "63", b""));
    refused(invoke(&pg, "list-reuse-reviews", "8100", b""));
}

#[test]
fn reuse_review_checks_the_pinned_journal_and_source_relations() {
    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../migrations/postgres/0007_credential_reuse.sql"),
        include_str!("../../../migrations/postgres/0017_identity_journal.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let review = |body: &[u8]| invoke(&pg, "reuse-review", reuse_review::REPORT_RUN, body);
    let pinned = reuse_review::exercise(|operation, id, body| invoke(&pg, operation, id, body));
    let recorded = reuse::recorded().encode().unwrap();
    assert!(invoke(&pg, "put-reuse", "89", &recorded).status.success());
    refused(invoke(&pg, "reuse-review", "89", &pinned));
    let mut invalid: Value = serde_json::from_slice(&pinned).unwrap();
    invalid["selections"][0]["raw_value"] = json!("SYNTHETIC-CANARY");
    refused(review(&serde_json::to_vec(&invalid).unwrap()));
    refused(review(&[b' '; 4097]));
    let mut output = broker_command(&pg, "reuse-review", reuse_review::REPORT_RUN)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = output.stdin.take().unwrap().write_all(&pinned);
    refused(output.wait_with_output().unwrap());
    for table in [
        "coverage_v1",
        "scan_v1",
        "identity_event_v1",
        "credential_reuse_v1",
    ] {
        assert!(pg.sql(&format!(
            "GRANT UPDATE ON ds_private.{table} TO ds_coverage"
        )));
        refused(review(&pinned));
        assert!(pg.sql(&format!(
            "REVOKE UPDATE ON ds_private.{table} FROM ds_coverage"
        )));
    }
    assert!(review(&pinned).status.success());
    assert!(pg.sql(&format!(
        "UPDATE ds_private.credential_reuse_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id={}",
        reuse_review::REPORT_RUN
    )));
    refused(review(&pinned));
}

#[test]
fn openpgp_reports_use_the_isolated_broker() {
    const RAW: &[u8] = include_bytes!("../../../fixtures/openpgp-keybox-v1.kbx");
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    refused(invoke(&pg, "put-openpgp", "1", openpgp::KEYBOX));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0008_openpgp.sql"
    )));
    openpgp::exercise(
        &mut IsolatedBroker(&pg),
        [&RunId::parse("1").unwrap(), &RunId::parse("2").unwrap()],
    );
    openpgp::exercise_paging(&mut IsolatedBroker(&pg));
    refused(invoke(&pg, "put-openpgp", "3", RAW));
    refused(invoke(&pg, "put-openpgp", "3", &[b' '; 16385]));
    refused(invoke(&pg, "list-openpgp", "01", b""));
    let [keybox, binary] = openpgp::records();
    let mut invalid = json!(keybox);
    invalid["entries"][0]["fingerprint"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        "put-openpgp",
        "3",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let first_bytes = keybox.encode().unwrap();
    let second_bytes = binary.encode().unwrap();
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-openpgp", "3", &first_bytes));
        let second = scope.spawn(|| invoke(&pg, "put-openpgp", "3", &second_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        refused(second);
        keybox
    } else {
        refused(first);
        assert!(second.status.success());
        binary
    };
    assert_eq!(result(invoke(&pg, "get-openpgp", "3", b"")), json!(winner));
    assert!(pg.sql("GRANT UPDATE ON ds_private.openpgp_v1 TO ds_coverage"));
    refused(invoke(&pg, "list-openpgp", "", b""));
    refused(invoke(&pg, "get-openpgp", "1", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.openpgp_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.openpgp_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id IN (1,8101)"));
    refused(invoke(&pg, "get-openpgp", "1", b""));
    refused(invoke(&pg, "list-openpgp", "8000", b""));
}

#[test]
fn ssh_reports_use_the_isolated_broker_and_remain_immutable() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    refused(invoke(&pg, "put-ssh", "60", ssh::CAPTURE));
    assert!(pg.sql(include_str!("../../../migrations/postgres/0009_ssh.sql")));
    ssh::exercise(&mut IsolatedBroker(&pg));
    refused(invoke(
        &pg,
        "put-ssh",
        "62",
        include_bytes!("../../../fixtures/ssh-public-v1.txt"),
    ));
    refused(invoke(&pg, "put-ssh", "62", &[b' '; 8193]));
    refused(invoke(&pg, "list-ssh", "01", b""));
    refused(invoke(&pg, "get-ssh", "62", b""));
    let [authorized, public] = ssh::records();
    let authorized_bytes = authorized.encode().unwrap();
    let public_bytes = public.encode().unwrap();
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-ssh", "62", &authorized_bytes));
        let second = scope.spawn(|| invoke(&pg, "put-ssh", "62", &public_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        refused(second);
        authorized
    } else {
        refused(first);
        assert!(second.status.success());
        public
    };
    assert_eq!(result(invoke(&pg, "get-ssh", "62", b"")), json!(winner));
    assert!(pg.sql("GRANT UPDATE ON ds_private.ssh_v1 TO ds_coverage"));
    refused(invoke(&pg, "list-ssh", "", b""));
    refused(invoke(&pg, "get-ssh", "60", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.ssh_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.ssh_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id IN (60,8101)"));
    refused(invoke(&pg, "get-ssh", "60", b""));
    refused(invoke(&pg, "list-ssh", "8000", b""));
}

#[test]
fn x509_reports_use_the_isolated_broker_and_revalidate_stored_paths() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    refused(invoke(&pg, "put-x509", "70", x509::BUNDLE));
    assert!(pg.sql(include_str!("../../../migrations/postgres/0010_x509.sql")));
    x509::exercise(&mut IsolatedBroker(&pg));
    refused(invoke(
        &pg,
        "put-x509",
        "72",
        b"-----BEGIN CERTIFICATE-----\nSYNTHETIC-CANARY",
    ));
    refused(invoke(&pg, "put-x509", "72", &[b' '; 8193]));
    refused(invoke(&pg, "list-x509", "01", b""));
    let [context, verified] = x509::records();
    let context_bytes = context.encode().unwrap();
    let verified_bytes = verified.encode().unwrap();
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-x509", "72", &context_bytes));
        let second = scope.spawn(|| invoke(&pg, "put-x509", "72", &verified_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        refused(second);
        context
    } else {
        refused(first);
        assert!(second.status.success());
        verified
    };
    assert_eq!(result(invoke(&pg, "get-x509", "72", b"")), json!(winner));
    assert!(pg.sql("GRANT UPDATE ON ds_private.x509_v1 TO ds_coverage"));
    refused(invoke(&pg, "list-x509", "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.x509_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.x509_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id IN (71,8101)"));
    refused(invoke(&pg, "get-x509", "71", b""));
    refused(invoke(&pg, "list-x509", "8000", b""));
}

#[test]
fn x509_comparisons_replay_through_the_isolated_broker() {
    use ds_domain::{
        file_objects::history::Capture,
        x509::{
            comparison::{Comparison, MAX_BYTES},
            CertificateFile, RecordedCertificateSources,
        },
    };
    let pg = Cluster::create();
    pg.setup_role();
    let fixture = include_bytes!("../../../fixtures/x509-comparison-v1.json");
    let put = "put-x509-comparison";
    let get = "get-x509-comparison";
    let list = "list-x509-comparisons";
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    refused(invoke(&pg, put, "1", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0020_x509_comparison.sql"
    )));
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, put, "1", fixture)),
            json!({"stored":true})
        );
    }
    let bytes = invoke(&pg, get, "1", b"");
    assert_eq!(
        Comparison::decode(&bytes.stdout),
        Comparison::decode(fixture)
    );
    assert!(bytes.status.success() && bytes.stderr.is_empty());
    let mut changed: Value = serde_json::from_slice(fixture).unwrap();
    changed["later"]["observed_at"] = json!(1772409601_i64);
    let valid_alternative = serde_json::to_vec(&changed).unwrap();
    assert!(Comparison::decode(&valid_alternative).is_some());
    refused(invoke(&pg, put, "1", &valid_alternative));
    changed["earlier"]["source_path"] = json!("synthetic-canary");
    refused(invoke(
        &pg,
        put,
        "2",
        &serde_json::to_vec(&changed).unwrap(),
    ));
    refused(invoke(&pg, put, "2", &[b' '; MAX_BYTES + 1]));
    let output_path = pg.root.join("regular-x509-comparison-output");
    let regular = fs::File::create_new(&output_path).unwrap();
    refused(
        broker_command(&pg, get, "1")
            .stdout(regular)
            .output()
            .unwrap(),
    );
    assert_eq!(fs::metadata(&output_path).unwrap().len(), 0);

    assert!(pg.sql("INSERT INTO ds_private.x509_comparison_v1
        SELECT run, snapshot FROM generate_series(2, 101) run, ds_private.x509_comparison_v1 WHERE run_id=1"));
    let first = result(invoke(&pg, list, "", b""));
    assert_eq!(first["runs"].as_array().unwrap().len(), 100);
    assert_eq!(first["next_after"], "100");
    assert_eq!(first["runs"][0]["shared_public_keys"], 2);
    assert_eq!(first["runs"][0]["identical_certificates"], 1);
    let second = result(invoke(&pg, list, "100", b""));
    assert_eq!(second["runs"][0]["run"], "101");
    assert_eq!(second["next_after"], Value::Null);
    assert!(pg.sql(
        "UPDATE ds_private.x509_comparison_v1
        SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=101"
    ));
    refused(invoke(&pg, get, "101", b""));
    refused(invoke(&pg, list, "", b""));

    let sources = |sequence, completed_at: &str, count| RecordedCertificateSources {
        bundle_page: None,
        capture: Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: false,
            profile_registry_version: 4,
            candidates: 2,
        },
        files: vec![
            CertificateFile {
                ordinal: 0,
                certificates: (0..count).collect(),
            },
            CertificateFile {
                ordinal: 1,
                certificates: vec![0],
            },
        ],
    };
    let recorded = Comparison::decode(fixture)
        .unwrap()
        .with_recorded_sources([
            sources(17, "2026-02-28T00:00:00Z", 3),
            sources(18, "2026-03-01T00:00:00Z", 4),
        ])
        .unwrap();
    let frame = recorded.encode().unwrap();
    for _ in 0..2 {
        assert_eq!(
            result(invoke(&pg, put, "102", &frame)),
            json!({"stored":true})
        );
    }
    let out = invoke(&pg, get, "102", b"");
    assert!(out.status.success());
    let saved = Comparison::decode(&out.stdout).unwrap();
    assert_eq!(saved, recorded);
    assert_eq!(
        saved.graph().unwrap().graph(),
        recorded.graph().unwrap().graph()
    );
    let page = result(invoke(&pg, list, "101", b""));
    assert_eq!(page["runs"][0]["run"], "102");
    assert_eq!(page["runs"][0]["identical_certificates"], 1);
}

#[test]
fn keepass_metadata_uses_the_isolated_broker_and_validates_every_page_record() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    refused(invoke(&pg, "put-keepass", "81", keepass::INVENTORY));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0011_keepass.sql"
    )));
    refused(invoke(
        &pg,
        "put-keepass",
        "81",
        include_bytes!("../../../fixtures/kdbx-inventory-v1.kdbx"),
    ));
    let mut raw: Value = serde_json::from_slice(keepass::INVENTORY).unwrap();
    raw["inventory"]["entries"][0]["current"]["password"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        "put-keepass",
        "81",
        &serde_json::to_vec(&raw).unwrap(),
    ));
    keepass::exercise(&mut IsolatedBroker(&pg));

    let bytes = KeepassSnapshot::decode(keepass::INVENTORY)
        .unwrap()
        .encode()
        .unwrap();
    let attempts = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, "put-keepass", "82", &bytes));
        let second = scope.spawn(|| invoke(&pg, "put-keepass", "82", &bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for attempt in attempts {
        assert_eq!(result(attempt), json!({"stored":true}));
    }
    assert!(pg.sql("GRANT UPDATE ON ds_private.keepass_v1 TO ds_coverage"));
    refused(invoke(&pg, "list-keepass", "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.keepass_v1 FROM ds_coverage"));
    assert!(pg.sql("UPDATE ds_private.keepass_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=8101"));
    refused(invoke(&pg, "get-keepass", "8101", b""));
    refused(invoke(&pg, "list-keepass", "8000", b""));
}

#[test]
fn kube_reports_round_trip_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let put = "put-kubernetes";
    let get = "get-kubernetes";
    let list = "list-kubernetes";
    let fixture = kube_contract::FIXTURE;
    refused(invoke(&pg, put, "60", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0013_kubernetes.sql"
    )));
    for run in ["0", "060", "4294967296"] {
        refused(invoke(&pg, put, run, fixture));
    }

    let mut invalid: Value = serde_json::from_slice(fixture).unwrap();
    invalid["secrets"][0]["resource_name"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        put,
        "60",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(
        &pg,
        put,
        "60",
        &vec![b' '; kubernetes::MAX_BYTES + 1],
    ));
    let file = std::fs::File::open(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/kubernetes-snapshot-v1.json"
    ))
    .unwrap();
    refused(broker_command(&pg, put, "60").stdin(file).output().unwrap());
    refused(invoke(&pg, get, "60", b""));

    kube_contract::exercise(&mut IsolatedBroker(&pg));
    assert!(pg.sql("ALTER ROLE ds_coverage SET default_transaction_isolation='repeatable read'"));
    kube_contract::exercise_concurrent(|run, reports| {
        let writes = reports.map(|report| report.encode().unwrap());
        let accepted = std::thread::scope(|scope| {
            let first = scope.spawn(|| invoke(&pg, put, run.as_str(), &writes[0]));
            let second = scope.spawn(|| invoke(&pg, put, run.as_str(), &writes[1]));
            [first.join().unwrap(), second.join().unwrap()].map(|out| {
                if out.status.success() {
                    assert_eq!(result(out), json!({"stored":true}));
                    true
                } else {
                    refused(out);
                    false
                }
            })
        });
        let reopened = invoke(&pg, get, run.as_str(), b"");
        assert!(reopened.status.success());
        (
            accepted,
            KubernetesSnapshot::decode(&reopened.stdout).unwrap(),
        )
    });

    let stdout_path = pg.root.join("regular-output");
    let file = std::fs::File::create(&stdout_path).unwrap();
    refused(
        broker_command(&pg, get, "60")
            .stdout(file)
            .output()
            .unwrap(),
    );
    assert_eq!(std::fs::metadata(stdout_path).unwrap().len(), 0);

    assert_eq!(
        result(invoke(&pg, get, "60", b"")),
        serde_json::from_slice::<Value>(fixture).unwrap()
    );
    assert_eq!(
        result(invoke(&pg, put, "9", fixture)),
        json!({"stored":true})
    );
    assert_eq!(
        result(invoke(&pg, put, "10", fixture)),
        json!({"stored":true})
    );
    let numeric = result(invoke(&pg, list, "", b""));
    assert_eq!(numeric["runs"][0]["run"], "9");
    assert_eq!(numeric["runs"][1]["run"], "10");

    assert!(!pg.sql(
        "INSERT INTO ds_private.kubernetes_v1 VALUES (1, convert_to(repeat(' ', 65537), 'UTF8'))"
    ));
    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.kubernetes_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "60", b""));
    refused(invoke(&pg, list, "", b""));
    assert!(pg.sql("REVOKE UPDATE (snapshot) ON ds_private.kubernetes_v1 FROM ds_coverage"));
    assert!(pg.sql("ALTER TABLE ds_private.kubernetes_v1 SET UNLOGGED"));
    refused(invoke(&pg, get, "60", b""));
    assert!(pg.sql("ALTER TABLE ds_private.kubernetes_v1 SET LOGGED"));
    assert!(pg.sql(
        "UPDATE ds_private.kubernetes_v1
         SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=8101"
    ));
    refused(invoke(&pg, get, "8101", b""));
    refused(invoke(&pg, list, "8000", b""));
    assert_eq!(
        result(invoke(&pg, get, "60", b"")),
        serde_json::from_slice::<Value>(fixture).unwrap()
    );
}

#[test]
fn kube_comparisons_reopen_through_the_isolated_broker() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let put = "put-kubernetes-comparison";
    let get = "get-kubernetes-comparison";
    let list = "list-kubernetes-comparisons";
    let fixture = kube_contract::COMPARISON_FIXTURE;
    refused(invoke(&pg, put, "60", fixture));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0014_kubernetes_comparison.sql"
    )));
    refused(invoke(&pg, put, "060", fixture));
    refused(invoke(&pg, put, "60", kube_contract::FIXTURE));
    refused(invoke(
        &pg,
        put,
        "60",
        &vec![b' '; kube_comparison::MAX_BYTES + 1],
    ));
    let mut invalid: Value = serde_json::from_slice(fixture).unwrap();
    invalid["scopes"][0]["secrets"][0]["name"]["secret_name"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        put,
        "60",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    let input = std::fs::File::open(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/kubernetes-comparison-v1.json"
    ))
    .unwrap();
    refused(
        broker_command(&pg, put, "60")
            .stdin(input)
            .output()
            .unwrap(),
    );
    kube_contract::exercise_comparisons(&mut IsolatedBroker(&pg));
    assert!(pg.sql("ALTER ROLE ds_coverage SET default_transaction_isolation='repeatable read'"));
    kube_contract::exercise_concurrent_comparisons(|run, reports| {
        let writes = reports.map(|report| report.encode().unwrap());
        let accepted = std::thread::scope(|scope| {
            let first = scope.spawn(|| invoke(&pg, put, run.as_str(), &writes[0]));
            let second = scope.spawn(|| invoke(&pg, put, run.as_str(), &writes[1]));
            [first.join().unwrap(), second.join().unwrap()].map(|out| {
                if out.status.success() {
                    assert_eq!(result(out), json!({"stored":true}));
                    true
                } else {
                    refused(out);
                    false
                }
            })
        });
        let reopened = invoke(&pg, get, run.as_str(), b"");
        assert!(reopened.status.success());
        (
            accepted,
            kube_comparison::Comparison::decode(&reopened.stdout).unwrap(),
        )
    });

    let path = pg.root.join("regular-output");
    let file = std::fs::File::create(&path).unwrap();
    refused(
        broker_command(&pg, get, "60")
            .stdout(file)
            .output()
            .unwrap(),
    );
    assert_eq!(std::fs::metadata(path).unwrap().len(), 0);
    assert_eq!(
        result(invoke(&pg, get, "60", b"")),
        serde_json::from_slice::<Value>(fixture).unwrap()
    );
    assert!(pg.sql("GRANT UPDATE (snapshot) ON ds_private.kubernetes_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, get, "60", b""));
    refused(invoke(&pg, list, "", b""));
    assert!(
        pg.sql("REVOKE UPDATE (snapshot) ON ds_private.kubernetes_comparison_v1 FROM ds_coverage")
    );
    assert!(pg.sql("UPDATE ds_private.kubernetes_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=8101"));
    refused(invoke(&pg, get, "8101", b""));
    refused(invoke(&pg, list, "8000", b""));
}

#[test]
fn keepass_comparisons_validate_input_permissions_and_lookahead() {
    let pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    let pair = include_bytes!("../../../fixtures/keepass-comparison-v1.json");
    let put = "put-keepass-comparison";
    let get = "get-keepass-comparison";
    let list = "list-keepass-comparisons";
    refused(invoke(&pg, put, "91", pair));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0012_keepass_comparison.sql"
    )));
    refused(invoke(&pg, put, "91", keepass::INVENTORY));
    let expected: Value = serde_json::from_slice(pair).unwrap();
    let mut invalid = expected.clone();
    invalid["matches"][0]["uuid"] = json!("SYNTHETIC-CANARY");
    refused(invoke(
        &pg,
        put,
        "91",
        &serde_json::to_vec(&invalid).unwrap(),
    ));
    refused(invoke(
        &pg,
        put,
        "91",
        &vec![b' '; ds_domain::keepass::MAX_COMPARISON_BYTES + 1],
    ));
    refused(invoke(&pg, get, "91", b""));
    let canonical = ds_domain::keepass::KeepassComparison::decode(pair)
        .unwrap()
        .encode()
        .unwrap();
    std::thread::scope(|scope| {
        let a = scope.spawn(|| invoke(&pg, put, "91", pair));
        let b = scope.spawn(|| invoke(&pg, put, "91", &canonical));
        for attempt in [a.join().unwrap(), b.join().unwrap()] {
            assert_eq!(result(attempt), json!({"stored":true}));
        }
    });
    let mut conflicting = expected.clone();
    conflicting["matches"] = json!([]);
    refused(invoke(
        &pg,
        put,
        "91",
        &serde_json::to_vec(&conflicting).unwrap(),
    ));
    assert_eq!(result(invoke(&pg, get, "91", b"")), expected);
    assert_eq!(
        result(invoke(&pg, list, "", b"")),
        json!({"schema_version":1,"runs":[{
        "run":"91","earlier_observed_at":"2026-03-01T00:00:00Z",
        "later_observed_at":"2026-03-02T00:00:00Z","compared_at":"2026-03-03T00:00:00Z",
        "earlier_entries":2,"later_entries":2,"matched_entries":1
    }],"next_after":null})
    );
    let source = |sequence, completed_at: &str| ds_domain::keepass::RecordedKeepassSource {
        capture: ds_domain::file_objects::history::Capture {
            sequence,
            completed_at: completed_at.into(),
            complete: true,
            profile_registry_version: 4,
            candidates: 3,
        },
        vault_ordinal: 1,
        key_file_ordinal: Some(2),
    };
    let recorded = ds_domain::keepass::KeepassComparison::decode(pair)
        .unwrap()
        .with_recorded_sources([
            source(1, "2026-03-01T00:00:00Z"),
            source(2, "2026-03-02T00:00:00Z"),
        ])
        .unwrap();
    let bytes = recorded.encode().unwrap();
    assert_eq!(
        result(invoke(&pg, put, "92", &bytes)),
        json!({"stored":true})
    );
    assert_eq!(
        ds_domain::keepass::KeepassComparison::decode(&invoke(&pg, get, "92", b"").stdout),
        Some(recorded),
    );
    assert_eq!(result(invoke(&pg, list, "91", b""))["runs"][0]["run"], "92");

    assert!(pg.sql(
        "INSERT INTO ds_private.keepass_comparison_v1
        SELECT id, snapshot FROM generate_series(8001,8101) AS id
        CROSS JOIN ds_private.keepass_comparison_v1 WHERE run_id=91"
    ));
    let page = result(invoke(&pg, list, "8000", b""));
    assert_eq!(page["runs"].as_array().unwrap().len(), 100);
    assert_eq!(page["next_after"], "8100");
    let page = result(invoke(&pg, list, "8100", b""));
    assert_eq!(page["runs"].as_array().unwrap().len(), 1);
    assert_eq!(page["runs"][0]["run"], "8101");
    assert_eq!(page["next_after"], Value::Null);
    assert!(pg.sql("GRANT UPDATE ON ds_private.keepass_comparison_v1 TO ds_coverage"));
    refused(invoke(&pg, list, "", b""));
    assert!(pg.sql("REVOKE UPDATE ON ds_private.keepass_comparison_v1 FROM ds_coverage"));
    assert!(pg.sql(
        "UPDATE ds_private.keepass_comparison_v1
        SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=8101"
    ));
    refused(invoke(&pg, get, "8101", b""));
    refused(invoke(&pg, list, "8000", b""));
}

#[test]
fn archives_aws_profile_comparisons_with_the_exact_source_reports() {
    use ds_domain::formats::{
        lineage::{
            aws_profiles::{comparison::Comparison, AwsProfiles, ProfileSection},
            FormatLineage,
        },
        Format,
    };

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0006_formats.sql"),
        include_str!("../../../migrations/postgres/0021_format_lineage.sql"),
        include_str!("../../../migrations/postgres/0040_aws_profile_comparison.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let receipt = json!({"stored":true});
    for (id, observed) in [
        ("1", "2026-03-01T00:00:00Z"),
        ("2", "2026-03-02T00:00:00Z"),
        ("3", "2026-03-02T00:00:00Z"),
    ] {
        let report = FormatLineage::from_aws_profiles(
            FormatSnapshot::with_credential_values(
                observed,
                vec![(Format::AwsSharedProfile, Default::default())],
                None,
            )
            .unwrap(),
            AwsProfiles {
                sections: vec![ProfileSection {
                    file: 0,
                    source: None,
                }],
            },
        )
        .unwrap();
        assert_eq!(
            result(invoke(
                &pg,
                "put-format",
                id,
                &report.format().encode().unwrap()
            )),
            receipt
        );
        assert_eq!(
            result(invoke(
                &pg,
                "put-format-lineage",
                id,
                &report.encode().unwrap()
            )),
            receipt
        );
    }
    let request = br#"{"schema_version":1,"earlier":"1","later":"2","alignment":{"profiles":[{"earlier":0,"later":0}]}}"#;
    let save = |id, request: &[u8]| invoke(&pg, "save-aws-profile-comparison", id, request);
    let get = |id| invoke(&pg, "get-aws-profile-comparison", id, b"");
    let list = |cursor| invoke(&pg, "list-aws-profile-comparisons", cursor, b"");
    let replies = std::thread::scope(|scope| {
        let first = scope.spawn(|| save("10", request));
        let second = scope.spawn(|| save("10", request));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for reply in replies {
        assert_eq!(result(reply), receipt);
    }
    let archived = get("10");
    assert!(archived.status.success(), "{archived:?}");
    assert!(Comparison::decode(&archived.stdout).is_some());
    refused(save(
        "10",
        br#"{"schema_version":1,"earlier":"1","later":"3","alignment":{"profiles":[]}}"#,
    ));
    for id in ["11", "12", "13", "14"] {
        assert_eq!(result(save(id, request)), receipt);
    }
    assert_eq!(result(list(""))["next_after"], "13");
    assert_eq!(result(list("13"))["runs"][0]["run"], "14");

    assert!(pg.sql("GRANT UPDATE(snapshot) ON ds_private.aws_profile_comparison_v1 TO ds_coverage"));
    refused(get("10"));
    assert!(
        pg.sql("REVOKE UPDATE(snapshot) ON ds_private.aws_profile_comparison_v1 FROM ds_coverage")
    );
    assert!(pg.sql("ALTER TABLE ds_private.aws_profile_comparison_v1 DROP CONSTRAINT aws_profile_comparison_v1_earlier_report_id_fkey"));
    refused(get("10"));
    assert!(pg.sql("ALTER TABLE ds_private.aws_profile_comparison_v1 ADD FOREIGN KEY (earlier_report_id) REFERENCES ds_private.format_lineage_v1(run_id)"));

    assert!(
        pg.sql("UPDATE ds_private.aws_profile_comparison_v1 SET later_report_id=3 WHERE run_id=14")
    );
    assert_eq!(get("10").stdout, archived.stdout);
    refused(get("14"));
    refused(list(""));
}

#[test]
fn compares_capture_lineage_at_a_shared_receipt_with_explicit_alignment() {
    use ds_domain::scan_lineage::capture::comparison::Comparison;

    let pg = Cluster::create();
    pg.setup_role();
    for migration in [
        include_str!("../../../migrations/postgres/0003_coverage.sql"),
        include_str!("../../../migrations/postgres/0004_scan.sql"),
        include_str!("../../../migrations/postgres/0005_lineage.sql"),
        include_str!("../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let earlier = ScanLineage::decode(FIXTURE).unwrap();
    let mut later = json!(earlier);
    later["scan"]["started_ns"] = json!(1_700_000_001_000_000_000_i64);
    later["scan"]["completed_ns"] = json!(1_700_000_002_000_000_000_i64);
    later["scan"]["profiles"].as_array_mut().unwrap().reverse();
    later["references"] = json!([
        {"workload":19,"occurrence":1,"observed_ns":1_700_000_004_000_000_000_i64,"valid_from_ns":1_700_000_004_000_000_000_i64},
        {"workload":7,"occurrence":1,"observed_ns":1_700_000_004_000_000_000_i64,"valid_from_ns":1_700_000_004_000_000_000_i64},
        {"workload":20,"occurrence":0,"observed_ns":1_700_000_004_000_000_000_i64,"valid_from_ns":1_700_000_004_000_000_000_i64}
    ]);
    let later = serde_json::to_vec(&later).unwrap();
    assert_eq!(
        result(invoke(&pg, "put-lineage-with-receipt", "9", FIXTURE)),
        json!({"stored":true,"sequence":1})
    );
    assert_eq!(
        result(invoke(&pg, "put-lineage", "7", &later)),
        json!({"stored":true})
    );
    let compare = |request: &Value| {
        invoke(
            &pg,
            "compare-capture-lineage",
            "",
            &serde_json::to_vec(request).unwrap(),
        )
    };
    let mut request = json!({
        "schema_version":1,
        "earlier":{"run":"9","as_of":"2023-11-14T22:13:24Z"},
        "later":{"run":"7","as_of":"2023-11-14T22:13:25Z"},
        "references_through":1,
        "files":[{"earlier":0,"later":1}],
        "alignment":{"workloads":[]}
    });
    let before = result(compare(&request));
    assert!(before["later"]["references"]["summary"]["receipt"].is_null());
    assert_eq!(
        result(invoke(&pg, "put-lineage-with-receipt", "7", &later)),
        json!({"stored":true,"sequence":2})
    );
    assert_eq!(result(compare(&request)), before);
    request["references_through"] = Value::Null;
    request["alignment"]["workloads"] = json!([{"earlier":7,"later":19}]);
    let reply = compare(&request);
    assert!(
        reply.status.success() && reply.stderr.is_empty(),
        "{reply:?}"
    );
    let comparison = Comparison::decode(&reply.stdout).unwrap();
    let report = json!(comparison.report().unwrap());
    assert_eq!(report["references_through"], 2);
    assert_eq!(report["files"][0]["earlier"]["profile"], "dotenv");
    assert_eq!(report["files"][0]["later"]["profile"], "dotenv");
    assert_eq!(
        report["files"][0]["paired"][0]["earlier"]["state"],
        "active"
    );
    assert_eq!(report["files"][0]["paired"][0]["later"]["state"], "active");
    assert_eq!(
        report["files"][0]["unpaired_later"][0]["declaration"]["workload"],
        7
    );
    let graph = comparison.graph().unwrap();
    assert!(graph.node("earlier.occ.00000").is_some());
    assert!(graph.node("later.occ.00001").is_some());
    assert!(graph.node("later.workload.20").is_none());
    assert!(graph
        .graph()
        .relationships
        .iter()
        .all(|edge| edge.confidence == Confidence::Declared));
    assert!(graph.graph().relationships.iter().all(|edge| {
        edge.to_id.starts_with("earlier.") == edge.from_id.starts_with("earlier.")
    }));
    let save = |id, request: &Value| {
        invoke(
            &pg,
            "save-capture-lineage-comparison",
            id,
            &serde_json::to_vec(request).unwrap(),
        )
    };
    let get = |id| invoke(&pg, "get-capture-lineage-comparison", id, b"");
    let list = |after| invoke(&pg, "list-capture-lineage-comparisons", after, b"");
    refused(save("10", &request));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0039_capture_lineage_comparison.sql"
    )));
    let receipt = json!({"stored":true,"references_through":2});
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| save("10", &request));
        let second = scope.spawn(|| save("10", &request));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for reply in [first, second] {
        assert_eq!(result(reply), receipt);
    }
    let archived = json!(comparison);
    assert_eq!(result(get("10")), archived);
    assert_eq!(
        result(invoke(&pg, "put-lineage-with-receipt", "500", FIXTURE))["sequence"],
        3
    );
    assert_eq!(result(save("10", &request)), receipt);
    assert_eq!(result(get("10")), archived);
    let mut conflicting = request.clone();
    conflicting["references_through"] = json!(3);
    refused(save("10", &conflicting));
    let mut pinned = request.clone();
    pinned["references_through"] = json!(2);
    for id in ["11", "12", "13", "14", "15"] {
        assert_eq!(result(save(id, &pinned)), receipt);
    }
    let page = result(list(""));
    assert_eq!(page["runs"].as_array().unwrap().len(), 4);
    assert_eq!(page["runs"][0]["run"], "10");
    assert_eq!(page["runs"][0]["paired_files"], 1);
    assert_eq!(page["next_after"], "13");
    let page = result(list("13"));
    assert_eq!(page["runs"].as_array().unwrap().len(), 2);
    assert!(page["next_after"].is_null());

    assert!(
        pg.sql("GRANT UPDATE(snapshot) ON ds_private.capture_lineage_comparison_v1 TO ds_coverage")
    );
    refused(get("10"));
    assert!(pg.sql(
        "REVOKE UPDATE(snapshot) ON ds_private.capture_lineage_comparison_v1 FROM ds_coverage"
    ));
    assert!(pg.sql("ALTER TABLE ds_private.capture_lineage_comparison_v1 DROP CONSTRAINT capture_lineage_comparison_v1_later_scan_run_id_fkey"));
    refused(get("10"));
    assert!(pg.sql("ALTER TABLE ds_private.capture_lineage_comparison_v1 ADD CONSTRAINT capture_lineage_comparison_v1_later_scan_run_id_fkey FOREIGN KEY(later_scan_run_id) REFERENCES ds_private.scan_v1(run_id)"));

    assert!(pg.sql("UPDATE ds_private.capture_lineage_comparison_v1 SET snapshot=snapshot || convert_to(' ', 'UTF8') WHERE run_id=14"));
    assert_eq!(result(get("10")), archived);
    refused(list(""));
    assert!(pg.sql(r#"UPDATE ds_private.lineage_v1
        SET declarations=convert_to(replace(convert_from(declarations,'UTF8'),'"workload":7,','"workload":8,'),'UTF8')
        WHERE run_id=7"#));
    refused(get("10"));
    refused(save("10", &pinned));
    request["later"]["run"] = json!("99");
    refused(compare(&request));
    request["later"]["run"] = json!("07");
    refused(compare(&request));
    request["earlier"]["run"] = json!("7");
    request["later"]["run"] = json!("9");
    refused(compare(&request));
}

#[test]
fn temporal_lineage_is_committed_atomically_and_validated_on_read() {
    let put_with_receipt = "put-lineage-with-receipt";
    let mut pg = Cluster::create();
    pg.setup_role();
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0003_coverage.sql"
    )));
    assert!(pg.sql(include_str!("../../../migrations/postgres/0004_scan.sql")));
    refused(invoke(&pg, "put-lineage", "1", FIXTURE));
    refused(invoke(&pg, "get-scan", "1", b""));
    assert!(pg.sql(include_str!(
        "../../../migrations/postgres/0005_lineage.sql"
    )));
    let expected = ScanLineage::decode(FIXTURE).unwrap();
    contract::exercise(
        &mut IsolatedBroker(&pg),
        &RunId::parse("1").unwrap(),
        &expected,
    );
    let request = br#"{"schema_version":1}"#;
    let read_capture = |pg: &Cluster, run| invoke(pg, "capture-lineage-snapshot", run, request);
    refused(read_capture(&pg, "1"));
    refused(invoke(&pg, put_with_receipt, "7", FIXTURE));
    refused(invoke(&pg, "get-scan", "7", b""));
    for migration in [
        include_str!("../../../migrations/postgres/0017_identity_journal.sql"),
        include_str!("../../../migrations/postgres/0018_workload_receipts.sql"),
    ] {
        assert!(pg.sql(migration));
    }
    let run = RunId::parse("1").unwrap();
    let before = contract::capture_prefix(&mut IsolatedBroker(&pg), &run, None);
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "1", b"")),
        json!({"sequence":1})
    );
    let attached = contract::exercise_capture(&mut IsolatedBroker(&pg), &run, &expected, &before);
    contract::exercise_write_with_receipt(&mut IsolatedBroker(&pg), &run, &expected, 1);
    refused(read_capture(&pg, "999"));
    assert!(pg.sql("GRANT UPDATE(sequence) ON ds_private.workload_receipt_v1 TO ds_coverage"));
    refused(read_capture(&pg, "1"));
    assert!(pg.sql("REVOKE UPDATE(sequence) ON ds_private.workload_receipt_v1 FROM ds_coverage"));
    let read = invoke(&pg, "get-lineage", "1", b"");
    assert!(read.status.success());
    let from_pg = ScanLineage::decode(&read.stdout).unwrap();
    assert_eq!(from_pg, expected);
    let graph = from_pg.graph().unwrap();
    assert_eq!(graph.mode(), ValidationMode::Synthetic);
    assert!(graph.has_incomplete_coverage());
    let edges = &graph.graph().relationships;
    assert_eq!(edges.len(), 2);
    assert_eq!(edges[0].from_id, "workload.7");
    assert_eq!(edges[0].to_id, "occ.00000");
    assert_eq!(edges[0].relation, Relation::References);
    assert_eq!(edges[0].confidence, Confidence::Declared);
    assert_eq!(
        result(invoke(&pg, "get-scan", "1", b"")),
        json!(expected.scan())
    );
    assert_eq!(
        result(invoke(&pg, "get", "1", b"")),
        json!(expected.scan().summary())
    );
    // Different wire order of the same declarations is a canonical retry.
    assert!(invoke(&pg, "put-lineage", "1", FIXTURE).status.success());

    let data: Value = serde_json::from_slice(FIXTURE).unwrap();
    let mut competing = data.clone();
    competing["references"][0]["workload"] = json!(20);
    let competing_bytes = serde_json::to_vec(&competing).unwrap();
    refused(invoke(&pg, "put-lineage", "1", &competing_bytes));
    assert_eq!(
        result(invoke(&pg, "get-lineage", "1", b"")),
        json!(expected)
    );
    // Both branches contend for the same base scan. Only one declaration set wins.
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, put_with_receipt, "2", FIXTURE));
        let second = scope.spawn(|| invoke(&pg, put_with_receipt, "2", &competing_bytes));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let winner = if first.status.success() {
        assert_eq!(result(first), json!({"stored":true,"sequence":2}));
        refused(second);
        ScanLineage::decode(FIXTURE).unwrap()
    } else {
        refused(first);
        assert_eq!(result(second), json!({"stored":true,"sequence":2}));
        ScanLineage::decode(&competing_bytes).unwrap()
    };
    assert_eq!(result(invoke(&pg, "get-lineage", "2", b"")), json!(winner));
    assert_eq!(
        result(invoke(&pg, "attach-workload-references", "2", b"")),
        json!({"sequence":2})
    );
    assert_eq!(
        contract::capture_prefix(&mut IsolatedBroker(&pg), &run, None)
            .source()
            .references_through,
        2
    );
    assert_eq!(
        contract::capture_prefix(&mut IsolatedBroker(&pg), &run, Some(1)),
        attached
    );

    // Exhaust the receipt counter after the declaration write has become possible.
    // The failed attachment must roll back coverage, scan and declarations together.
    assert!(pg.sql(
        "UPDATE ds_private.workload_receipt_v1 SET sequence=9223372036854775807 WHERE run_id=2"
    ));
    refused(invoke(&pg, put_with_receipt, "7", FIXTURE));
    for get in ["get", "get-scan", "get-lineage"] {
        refused(invoke(&pg, get, "7", b""));
    }
    assert!(pg.sql("UPDATE ds_private.workload_receipt_v1 SET sequence=2 WHERE run_id=2"));
    let [first, second] = std::thread::scope(|scope| {
        let first = scope.spawn(|| invoke(&pg, put_with_receipt, "7", FIXTURE));
        let second = scope.spawn(|| invoke(&pg, put_with_receipt, "7", FIXTURE));
        [first.join().unwrap(), second.join().unwrap()]
    });
    for out in [first, second] {
        assert_eq!(result(out), json!({"stored":true,"sequence":3}));
    }
    let imported = RunId::parse("7").unwrap();
    contract::exercise_write_with_receipt(&mut IsolatedBroker(&pg), &imported, &expected, 3);
    assert!(
        contract::capture_prefix(&mut IsolatedBroker(&pg), &imported, Some(2))
            .source()
            .reference_coverage
            .receipt
            .is_none()
    );

    for (field, invalid) in [
        ("occurrence", json!(2)),
        ("workload", json!(0)),
        ("observed_ns", json!(1699999999999999999_i64)),
        ("valid_to_ns", json!(1700000001000000000_i64)),
        ("path", json!("SYNTHETIC-CANARY")),
    ] {
        let mut bad = data.clone();
        bad["references"][1][field] = invalid;
        refused(invoke(
            &pg,
            "put-lineage",
            "3",
            &serde_json::to_vec(&bad).unwrap(),
        ));
        refused(invoke(&pg, "get-scan", "3", b""));
    }
    let mut duplicate = data.clone();
    duplicate["references"][1] = duplicate["references"][0].clone();
    refused(invoke(
        &pg,
        "put-lineage",
        "3",
        &serde_json::to_vec(&duplicate).unwrap(),
    ));
    let mut positional = data.clone();
    positional["references"][1] = json!([
        7,
        0,
        1700000002000000000_i64,
        1700000001000000000_i64,
        1700000005000000000_i64
    ]);
    refused(invoke(
        &pg,
        "put-lineage",
        "3",
        &serde_json::to_vec(&positional).unwrap(),
    ));

    let declarations: Vec<_> = (1..=128)
        .map(|workload| {
            json!({
                "workload":workload,"occurrence":0,"observed_ns":1700000002000000000_i64,
                "valid_from_ns":1700000001000000000_i64
            })
        })
        .collect();
    let mut limit = data.clone();
    limit["references"] = json!(declarations);
    assert!(invoke(
        &pg,
        "put-lineage",
        "5",
        &serde_json::to_vec(&limit).unwrap()
    )
    .status
    .success());
    assert_eq!(
        result(invoke(&pg, "get-lineage", "5", b""))["references"]
            .as_array()
            .unwrap()
            .len(),
        128
    );
    limit["references"].as_array_mut().unwrap().push(json!({
        "workload":129,"occurrence":0,"observed_ns":1700000002000000000_i64,
        "valid_from_ns":1700000001000000000_i64
    }));
    refused(invoke(
        &pg,
        "put-lineage",
        "6",
        &serde_json::to_vec(&limit).unwrap(),
    ));
    refused(invoke(&pg, "get-scan", "6", b""));

    assert!(pg.sql("ALTER TABLE ds_private.lineage_v1 ADD CHECK (run_id <> 4)"));
    refused(invoke(&pg, "put-lineage", "4", FIXTURE));
    refused(invoke(&pg, "get-scan", "4", b""));
    refused(invoke(&pg, "get", "4", b""));
    assert!(pg.sql("ALTER TABLE ds_private.lineage_v1 DISABLE TRIGGER ALL"));
    refused(invoke(&pg, "get-lineage", "1", b""));
    assert!(pg.sql("ALTER TABLE ds_private.lineage_v1 ENABLE TRIGGER ALL"));
    assert!(invoke(&pg, "get-lineage", "1", b"").status.success());
    assert!(pg.sql(
        "UPDATE ds_private.lineage_v1 SET declarations='SYNTHETIC-CANARY'::bytea WHERE run_id=1"
    ));
    refused(invoke(&pg, "get-lineage", "1", b""));
    refused(read_capture(&pg, "1"));
    assert!(invoke(&pg, "get-scan", "1", b"").status.success());
    assert!(pg.stop());
}
