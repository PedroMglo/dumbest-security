#![forbid(unsafe_code)]
//! Local repeated queries across a synthetic dependency chain. Measure
//! index construction separately from a series of different query roots.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_domain::graph::{decode, validate, Node, Relation, ValidationMode};
    use ds_sdk::{Direction, Limits, Session};
    use std::{hint::black_box, time::Instant};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    let domain = "domain.synthetic";
    let seed = decode(
        include_bytes!("../../../fixtures/graph-v1.json"),
        domain,
        ValidationMode::Synthetic,
    )
    .unwrap();
    let mut raw = seed.graph().clone();
    let mut obs = raw.observations[0].clone();
    let mut edge = raw.relationships[0].clone();
    raw.nodes.retain(|n| matches!(n, Node::Source { .. }));
    raw.observations.clear();
    raw.relationships.clear();
    edge.relation = Relation::DependsOn;
    for i in 0..5000 {
        let id = format!("workload.{i}");
        raw.nodes.push(Node::Workload {
            id: id.clone(),
            domain_id: domain.into(),
        });
        if i == 0 {
            continue;
        }
        obs.id = format!("obs.{i}");
        obs.subject_id = id.clone();
        raw.observations.push(obs.clone());
        edge.id = format!("rel.{i}");
        edge.from_id = id;
        edge.to_id = format!("workload.{}", i - 1);
        edge.observation_ids = vec![obs.id.clone()];
        raw.relationships.push(edge.clone());
    }
    let g = validate(raw, domain, ValidationMode::Synthetic).unwrap();
    assert_eq!(g.graph().nodes.len(), 5002);
    let session = Session::bind(&guard, &g, domain, ValidationMode::Synthetic).unwrap();
    let limits = Limits {
        nodes: 65,
        depth: 5,
        steps: 512,
    };
    for mode in ["lineage", "impact"] {
        for retained in [false, true] {
            let mut samples = [0u128; 51];
            let query = |i| {
                let root = format!("workload.{i}");
                let fresh = Session::bind(&guard, &g, domain, ValidationMode::Synthetic).unwrap();
                let start = Instant::now();
                let session = if retained { &session } else { &fresh };
                let response = match mode {
                    "impact" => session.impact(&root, limits),
                    _ => session.lineage(&root, Direction::Both, None, limits),
                }
                .unwrap();
                drop(fresh);
                let elapsed = start.elapsed().as_nanos();
                assert!(response.result.truncated);
                assert_eq!(
                    response.result.reached.len(),
                    if mode == "impact" { 5 } else { 10 }
                );
                black_box(response);
                elapsed
            };
            let cold = query(500);
            for (index, sample) in samples.iter_mut().enumerate() {
                *sample = query(1000 + index * 50);
            }
            samples.sort_unstable();
            println!("mode={mode} retained={retained} nodes=5002 assertions=4999 samples=51 first_ns={cold} median_ns={} p95_ns={}",samples[25],samples[48]);
        }
    }
    // Read only the benchmark process high-water mark, never print the status file.
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .unwrap()
        .split_ascii_whitespace()
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    println!("process_peak_rss_kib={kib}");
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
