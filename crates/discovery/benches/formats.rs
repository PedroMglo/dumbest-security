//! Separate sealed process. Only a fixed aggregate check can reach the parent.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::formats::classify;
    use std::{hint::black_box, process::Command, time::Instant};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    // Labels mean a field requiring review, including placeholders. The
    // deliberately unsupported spellings and syntax are missed positives.
    let corpus: &[(&[u8], bool)] = &[
        (br#"{"token":null}"#, true),
        (br#"{"nested":[{"password":"SYNTHETIC"}]}"#, true),
        (br#"[{"api_key":""}]"#, true),
        (b"export SECRET=placeholder", true),
        (b"TOKEN=", true),
        (b"password: synthetic", true),
        (b"access_token=synthetic", true),
        (br#"{"description":"secret"}"#, false),
        (br#"{"tokens":[]}"#, false),
        (b"# password=synthetic", false),
        (b"ordinary text", false),
        (b"key=value", false),
        (b"\x00opaque", false),
        (b"token=example in documentation", false),
    ];
    const REPEATS: usize = 10_000;
    const EXPECTED: [usize; 4] = [5, 1, 6, 2];
    if std::env::args().nth(1).as_deref() == Some("--sealed") {
        let guard = guard.restrict_to_memory().unwrap();
        for _ in 0..REPEATS {
            let mut observed = [0usize; 4];
            for &(bytes, positive) in corpus {
                let hit = classify(&guard, black_box(bytes)).potential_credential_field;
                observed[match (hit, positive) {
                    (true, true) => 0,
                    (true, false) => 1,
                    (false, false) => 2,
                    (false, true) => 3,
                }] += 1;
            }
            assert_eq!(observed, EXPECTED);
        }
        return;
    }
    let exe = std::env::current_exe().unwrap();
    let mut samples = [0u128; 7];
    for sample in &mut samples {
        let now = Instant::now();
        let status = Command::new(&exe)
            .env_clear()
            .arg("--sealed")
            .status()
            .unwrap();
        assert!(status.success());
        *sample = now.elapsed().as_micros();
    }
    samples.sort();
    println!("synthetic_cases={} tp={} fp={} tn={} fn={} samples=7 hints_per_sample={} median_us_including_startup={}",
        corpus.len(),EXPECTED[0],EXPECTED[1],EXPECTED[2],EXPECTED[3],REPEATS*corpus.len(),samples[3]);
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
