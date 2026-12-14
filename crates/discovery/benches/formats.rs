//! Separate sealed process. Only a fixed aggregate check can reach the parent.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn main() {
    use ds_discovery::formats::classify;
    use std::{hint::black_box, process::Command, time::Instant};
    let guard = ds_isolation::OfflineGuard::enter().unwrap();
    // Labels mean a field requiring review, including placeholders. The
    // unchanged corpus includes a deliberately ambiguous documentation line.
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
    // Additional cases exercise blind spots without retuning the rules.
    let extended: &[(&[u8], bool)] = &[
        (b"[[clients]]\npassword = 'placeholder'", true),
        (b"[auth]\nrefresh_token = 'example'", true),
        (b"plan:\n  credentials:\n    - api_key: placeholder", true),
        (b"service.credential = {secret = false}", true),
        (br#"{"config":[{"ACCESS_TOKEN":null}]}"#, true),
        (b"db_password=placeholder", true),
        (b"export Token=synthetic", true),
        (b"- token: placeholder", true),
        (b"---\ndescription: password", false),
        (b"examples = ['secret', 'token']", false),
        (b"token=grammar example", false),
        (b"# api_key=synthetic\n[app]\nversion = 1", false),
        (b"key: value\npassword_hint: test", false),
        (br#"{"labels":["secret","token"]}"#, false),
        (b"---\ntext: |\n  token: example", false),
        (b"\x00\x01api_key=synthetic", false),
    ];
    const EXTENDED: [usize; 4] = [6, 1, 7, 2];
    const REPEATS: usize = 10_000;
    const EXPECTED: [usize; 4] = [7, 1, 6, 0];
    if std::env::args().nth(1).as_deref() == Some("--sealed") {
        let guard = guard.restrict_to_memory().unwrap();
        for (cases, expected, n) in [(corpus, EXPECTED, REPEATS), (extended, EXTENDED, 1)] {
            for _ in 0..n {
                let mut observed = [0usize; 4];
                for &(bytes, positive) in cases {
                    let hit = classify(&guard, black_box(bytes)).potential_credential_field;
                    observed[match (hit, positive) {
                        (true, true) => 0,
                        (true, false) => 1,
                        (false, false) => 2,
                        (false, true) => 3,
                    }] += 1;
                }
                assert_eq!(observed, expected);
            }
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
    println!(
        "additional_cases={} tp={} fp={} tn={} fn={}",
        extended.len(),
        EXTENDED[0],
        EXTENDED[1],
        EXTENDED[2],
        EXTENDED[3]
    );
    println!("synthetic_cases={} tp={} fp={} tn={} fn={} samples=7 hints_per_sample={} median_us_including_startup={}",
        corpus.len(),EXPECTED[0],EXPECTED[1],EXPECTED[2],EXPECTED[3],REPEATS*corpus.len(),samples[3]);
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn main() {
    panic!("requires validated Linux guard");
}
